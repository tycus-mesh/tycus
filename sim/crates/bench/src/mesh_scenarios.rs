//! MLS over the replacement-network simulator (`crates/mesh`).
//!
//! Every payload is a real MLS message from the round 1–2 backends.
//! The mesh sees only opaque bytes; members decrypt what arrives.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, anyhow, ensure};
use bench_core::{GroupCfg, MlsBackend, MlsMember, Processed, group_id};
use mesh::ids::public_key;
use mesh::msg::{Capability, Right};
use mesh::topo::Net;
use mesh::{Forwarding, GroupTag, NodeId, SEC, SimConfig, SimMetrics, Time, World};

/// Create an MLS group whose members are `names` (the first creates it).
pub fn mls_group<B: MlsBackend>(names: &[String], cfg: &GroupCfg) -> Result<Vec<B::Member>> {
    mls_group_with_id::<B>(names, cfg, &group_id("mesh"))
}

/// [`mls_group`] with MLS group id `id` (a real group's is its 16 B group
/// tag, spec/mls.md §1).
pub fn mls_group_with_id<B: MlsBackend>(
    names: &[String],
    cfg: &GroupCfg,
    id: &[u8],
) -> Result<Vec<B::Member>> {
    let mut ms = names
        .iter()
        .map(|n| B::new_member(n, cfg))
        .collect::<Result<Vec<_>>>()?;
    ms[0].create_group(id)?;
    for i in 1..ms.len() {
        let kp = ms[i].key_package()?;
        let out = ms[0].add(&[kp])?;
        ms[0].merge_pending()?;
        for m in &mut ms[1..i] {
            m.process(&out.commit)?;
        }
        let welcome = out.welcome.ok_or_else(|| anyhow!("no welcome"))?;
        ms[i].join(&welcome, None)?;
    }
    Ok(ms)
}

/// The group's routing tag: derived from the admin (source) key, not MLS.
pub fn tag_for(world: &World, admin: usize) -> GroupTag {
    GroupTag::derive(&public_key(world.node_id(admin)), 1)
}

#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub net: String,
    pub forwarding: String,
    pub loss: f64,
    pub expected: usize,
    pub delivered: usize,
    pub decrypted: usize,
    pub app_duplicates: usize,
    /// Delivered messages MLS refused to decrypt.
    pub undecryptable: usize,
    pub latencies_ms: Vec<f64>,
    /// Totals at the end of the run.
    pub metrics: SimMetrics,
    /// Snapshot when the routes had settled, before any subscription
    /// (routing's cost from a cold start: LinkHellos and announces).
    pub routed: SimMetrics,
    /// When the routes had settled (s from the start; `None`: not within
    /// three announce periods).
    pub routed_s: Option<f64>,
    /// Snapshot when the first data message was sent (setup control cost).
    pub setup: SimMetrics,
    /// Distinct messages delivered, per node.
    pub per_node: BTreeMap<usize, usize>,
    /// (node, message index, delivery time in s relative to the first send).
    pub log: Vec<(usize, usize, f64)>,
}

impl Outcome {
    pub fn delivery_ratio(&self) -> f64 {
        if self.expected == 0 {
            1.0
        } else {
            self.delivered as f64 / self.expected as f64
        }
    }

    /// Radio airtime (s) after setup, by class
    /// [data, repair, control, recovery, security].
    pub fn air_s(&self) -> [f64; mesh::world::CLASSES] {
        let mut a = [0.0; mesh::world::CLASSES];
        for (i, v) in a.iter_mut().enumerate() {
            *v = (self.metrics.radio_air_us[i] - self.setup.radio_air_us[i]) as f64 / 1e6;
        }
        a
    }

    /// Airtime from the routes settling to the first data message: the
    /// tree's setup.
    pub fn setup_air_s(&self) -> f64 {
        (self.setup.radio_total_us() - self.routed.radio_total_us()) as f64 / 1e6
    }

    pub fn percentile_ms(&self, p: f64) -> f64 {
        if self.latencies_ms.is_empty() {
            return f64::NAN;
        }
        let mut v = self.latencies_ms.clone();
        v.sort_by(f64::total_cmp);
        v[((v.len() - 1) as f64 * p).round() as usize]
    }
}

/// Parameters of one group-delivery run.
#[derive(Clone, Debug)]
pub struct Plan {
    pub messages: usize,
    pub gap_s: f64,
    pub text: usize,
    /// Subscriptions are sent during [0, settle_s); data starts after.
    pub settle_s: f64,
    /// Give up this long after the last send.
    pub drain_s: f64,
    /// (node, down_at_s, up_at_s) relative to the first send.
    pub outages: Vec<(usize, f64, f64)>,
    /// Issue the sender a publish capability (needed unless
    /// CapPolicy::None). Members always get subscribe capabilities.
    pub caps: bool,
    /// Members whose subscribe capability they issued themselves, not the
    /// admin (their joins are refused).
    pub forged: Vec<usize>,
    /// Candidate tree roots, in order (empty: the admin, i.e. the source).
    pub roots: Vec<usize>,
    /// The member that sends (default: the source/admin).
    pub sender: Option<usize>,
    /// (pipe, at_s relative to the first send, up): link events.
    pub pipe_events: Vec<(usize, f64, bool)>,
    /// Pipes that start down.
    pub pipes_down: Vec<usize>,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            messages: 3,
            gap_s: 30.0,
            text: 32,
            settle_s: 300.0,
            drain_s: 3600.0,
            outages: Vec::new(),
            caps: false,
            forged: Vec::new(),
            roots: Vec::new(),
            sender: None,
            pipe_events: Vec::new(),
            pipes_down: Vec::new(),
        }
    }
}

fn s(t: f64) -> Time {
    (t * SEC as f64) as Time
}

/// Run `world` until every node has a route to each of `dests` (the
/// members and tree roots a scenario needs), at most three announce
/// periods: on radio a node bound after its neighbors passed an announce on
/// learns that origin at its next periodic announce (spec/net.md, Routing,
/// Link-up), so routes take up to a period to settle after a cold start.
/// Returns when they did (`None`: some still had none at the cap).
pub fn route(world: &mut World, dests: &[usize]) -> Result<Option<Time>> {
    let cap = world.now() + 3 * s(world.config().core.announce_s);
    Ok(world.run_until_routed(dests, cap)?.then(|| world.now()))
}

/// A world on `net`'s topology whose routes to the group's members (and
/// `roots`) have settled ([`route`]).
pub fn routed_world(net: &Net, roots: &[usize], cfg: SimConfig) -> Result<World> {
    let mut w = World::new(&net.topo, cfg)?;
    let dests: Vec<usize> = net.members.iter().chain(roots).copied().collect();
    route(&mut w, &dests)?;
    Ok(w)
}

/// Send `plan.messages` MLS application messages from `net.source` to the
/// group and decrypt them at every member.
pub fn group_delivery<B: MlsBackend>(net: &Net, cfg: SimConfig, plan: &Plan) -> Result<Outcome> {
    let forwarding = cfg.core.forwarding;
    let mut world = World::new(&net.topo, cfg)?;
    for &p in &plan.pipes_down {
        world.set_pipe_up(p, false)?;
    }
    let sender = plan.sender.unwrap_or(net.source);
    let dests: Vec<usize> = net
        .members
        .iter()
        .chain(&plan.roots)
        .chain([&net.source, &sender])
        .copied()
        .collect();
    let routed_at = route(&mut world, &dests)?;
    let routed = world.metrics().clone();
    let base = world.now() as f64 / SEC as f64;
    let names: Vec<String> = net
        .members
        .iter()
        .map(|&n| world.node_name(n).to_owned())
        .collect();
    let mut members = mls_group::<B>(&names, &GroupCfg::default())?;
    let admin = net.source;
    let tag = tag_for(&world, admin);
    let admin_id = world.node_id(admin);

    if forwarding != Forwarding::Unicast {
        let stagger = plan.settle_s * 0.5 / net.members.len() as f64;
        for (k, &n) in net.members.iter().enumerate() {
            world.run_until(s(base + stagger * k as f64))?;
            // Every join carries a subscribe capability, whatever the
            // policy; `None` only doesn't check it.
            let cap = if plan.forged.contains(&n) {
                world.subscribe_cap(n, n)
            } else {
                world.subscribe_cap(admin, n)
            };
            let roots = if plan.roots.is_empty() {
                vec![admin]
            } else {
                plan.roots.clone()
            };
            world.subscribe(n, tag, &roots, Some(cap))?;
        }
    }
    if plan.caps {
        let sid = world.node_id(sender);
        let c = Capability::issue(admin_id, 1, sid, Right::Publish);
        world.grant_publish(sender, c);
    }
    let t0 = base + plan.settle_s;
    world.run_until(s(t0))?;
    let setup = world.metrics().clone();
    for &(pipe, at, up) in &plan.pipe_events {
        world.schedule_pipe_up(s(t0 + at), pipe, up);
    }
    for &(node, down, up) in &plan.outages {
        world.schedule_node_up(s(t0 + down), node, false);
        world.schedule_node_up(s(t0 + up), node, true);
    }

    let source_m = net
        .members
        .iter()
        .position(|&n| n == sender)
        .ok_or_else(|| anyhow!("sender is not a member"))?;
    let mut plaintexts = Vec::new();
    let mut index: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut sent_at = Vec::new();
    let mut seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut out = Outcome {
        net: net.name.clone(),
        forwarding: format!("{forwarding:?}"),
        expected: plan.messages * (net.members.len() - 1 - plan.forged.len()),
        routed,
        routed_s: routed_at.map(|t| t as f64 / SEC as f64),
        setup,
        ..Outcome::default()
    };
    let others: Vec<usize> = net
        .members
        .iter()
        .copied()
        .filter(|n| *n != sender)
        .collect();
    // Outage ends (plus a grace period for hellos and rejoins).
    let last_up = plan
        .outages
        .iter()
        .map(|o| o.2 + 600.0)
        .chain(plan.pipe_events.iter().map(|e| e.1 + 600.0))
        .fold(0.0, f64::max);
    let end = t0 + plan.gap_s * plan.messages as f64 + plan.drain_s;
    let mut next = 0;
    loop {
        if next < plan.messages && world.now() >= s(t0 + plan.gap_s * next as f64) {
            // Exactly `plan.text` bytes, unique per message (32 B -> 169 B
            // of MLS ciphertext, as in rounds 1-2).
            let pt = format!("{next:0>width$}", width = plan.text).into_bytes();
            let ct = members[source_m].encrypt(&pt)?;
            index.insert(ct.clone(), next);
            plaintexts.push(pt);
            sent_at.push(world.now());
            // A send the source refuses because no branch's queue has
            // room is counted (`next_hop_full`) and not retried: the
            // message is simply undelivered.
            match forwarding {
                Forwarding::Unicast => {
                    for &o in &others {
                        refused_ok(world.send_unicast(sender, world.node_id(o), ct.clone()))?;
                    }
                }
                _ => {
                    refused_ok(world.send_group(sender, tag, ct))?;
                }
            }
            next += 1;
        }
        let horizon = if next < plan.messages {
            s(t0 + plan.gap_s * next as f64)
        } else {
            s(end)
        };
        if world.now() >= s(end) {
            break;
        }
        let Some(t) = world.next_time() else { break };
        if t > horizon {
            world.run_until(horizon)?;
        } else {
            world.step()?;
        }
        for d in world.take_deliveries() {
            let Some(&k) = index.get(&d.payload) else {
                continue;
            };
            let Some(mi) = net.members.iter().position(|&n| n == d.node) else {
                continue;
            };
            if !seen.insert((d.node, k)) {
                out.app_duplicates += 1;
                continue;
            }
            out.delivered += 1;
            *out.per_node.entry(d.node).or_default() += 1;
            out.log
                .push((d.node, k, (d.at - s(t0)) as f64 / SEC as f64));
            out.latencies_ms.push((d.at - sent_at[k]) as f64 / 1000.0);
            match members[mi].process(&d.payload) {
                Ok(Processed::Application(p)) if p == plaintexts[k] => out.decrypted += 1,
                Ok(_) => {}
                // Delivered, but MLS refuses it (e.g. arrived outside its
                // out-of-order window after a long partition).
                Err(_) => out.undecryptable += 1,
            }
        }
        // Stop once the network has nothing left to do for these messages:
        // otherwise periodic tree upkeep would be billed as per-message
        // airtime in runs that lose something.
        // Not while an outage is still to end: a returning node can still
        // trigger recovery (rejoin, replay), which must be counted.
        let outages_over = world.now() >= s(t0 + last_up);
        let pending = world.pending_resends();
        if next == plan.messages && world.idle() && pending == 0 && outages_over {
            break;
        }
    }
    ensure!(next == plan.messages, "not every message was sent");
    out.metrics = world.metrics().clone();
    Ok(out)
}

/// A send the node refused (`SendRefused`) is an outcome, not an error.
fn refused_ok<T>(r: Result<T>) -> Result<()> {
    match r {
        Ok(_) => Ok(()),
        Err(e) if e.downcast_ref::<mesh::SendRefused>().is_some() => Ok(()),
        Err(e) => Err(e),
    }
}

// ---- N4: MLS control ordering over the mesh --------------------------------

const APP: u8 = 1;
const PROPOSE: u8 = 2;
const COMMIT: u8 = 3;
const FETCH: u8 = 4;

/// Epoch field of a serialized MLS PublicMessage/PrivateMessage (cleartext
/// in both): version 2, wire format 2, group_id <varint>, epoch u64.
pub fn mls_epoch(b: &[u8]) -> Result<u64> {
    ensure!(b.len() > 5, "short MLS message");
    let prefix = b[4] >> 6;
    let n = 1usize << prefix;
    ensure!(n <= 4 && b.len() >= 4 + n, "bad varint");
    let mut len = usize::from(b[4] & 0x3f);
    for x in &b[5..4 + n] {
        len = (len << 8) | usize::from(*x);
    }
    let at = 4 + n + len;
    ensure!(b.len() >= at + 8, "short epoch");
    Ok(u64::from_be_bytes(b[at..at + 8].try_into()?))
}

fn envelope(kind: u8, epoch: u64, body: &[u8]) -> Vec<u8> {
    let mut v = vec![kind];
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn open(p: &[u8]) -> Option<(u8, u64, &[u8])> {
    (p.len() >= 9).then(|| {
        (
            p[0],
            u64::from_be_bytes(p[1..9].try_into().unwrap()),
            &p[9..],
        )
    })
}

struct Peer<M> {
    node: usize,
    m: M,
    /// Messages from a future epoch, held until its commit arrives.
    held: Vec<Vec<u8>>,
    /// Our proposed commit awaiting the sequencer, and when we sent it.
    pending: Option<(Vec<u8>, Time)>,
    fetch_sent: Option<Time>,
    plaintexts: Vec<Vec<u8>>,
}

/// Members, sequencer state and the mesh, driven together.
pub struct Ordered<B: MlsBackend> {
    pub world: World,
    peers: Vec<Peer<B::Member>>,
    admin: usize,
    tag: GroupTag,
    accepted: BTreeMap<u64, Vec<u8>>,
    pub held_total: usize,
    pub fetches: usize,
    pub rebuilt: usize,
    pub accepted_count: usize,
    retry_after: Time,
}

impl<B: MlsBackend> Ordered<B> {
    /// Members of `net` form an MLS group and join the mesh tree rooted at
    /// `net.source`, which is also the admin and sequencer.
    pub fn new(net: &Net, cfg: SimConfig) -> Result<Self> {
        let mut world = routed_world(net, &[net.source], cfg)?;
        let base = world.now() as f64 / SEC as f64;
        let names: Vec<String> = net
            .members
            .iter()
            .map(|&n| world.node_name(n).to_owned())
            .collect();
        let members = mls_group::<B>(&names, &GroupCfg::default())?;
        let tag = tag_for(&world, net.source);
        for (k, &n) in net.members.iter().enumerate() {
            world.run_until(s(base + 10.0 * k as f64))?;
            world.subscribe(
                n,
                tag,
                &[net.source],
                Some(world.subscribe_cap(net.source, n)),
            )?;
        }
        // Long enough for the joins.
        world.run_until(s(base + 900.0))?;
        let peers = net
            .members
            .iter()
            .zip(members)
            .map(|(&node, m)| Peer {
                node,
                m,
                held: Vec::new(),
                pending: None,
                fetch_sent: None,
                plaintexts: Vec::new(),
            })
            .collect();
        Ok(Self {
            world,
            peers,
            admin: net.source,
            tag,
            accepted: BTreeMap::new(),
            held_total: 0,
            fetches: 0,
            rebuilt: 0,
            accepted_count: 0,
            retry_after: s(900.0),
        })
    }

    fn peer(&self, node: usize) -> Result<usize> {
        self.peers
            .iter()
            .position(|p| p.node == node)
            .ok_or_else(|| anyhow!("node {node} is not a member"))
    }

    pub fn epoch(&self, node: usize) -> Result<u64> {
        Ok(self.peers[self.peer(node)?].m.epoch())
    }

    /// Distinct (epoch, authenticator) views across members.
    pub fn views(&self) -> BTreeSet<(u64, Vec<u8>)> {
        self.peers
            .iter()
            .map(|p| (p.m.epoch(), p.m.epoch_authenticator()))
            .collect()
    }

    pub fn received(&self, node: usize) -> Result<&[Vec<u8>]> {
        Ok(&self.peers[self.peer(node)?].plaintexts)
    }

    /// `node` sends an application message to the group.
    pub fn say(&mut self, node: usize, text: &[u8]) -> Result<()> {
        let i = self.peer(node)?;
        let ct = self.peers[i].m.encrypt(text)?;
        let e = self.peers[i].m.epoch();
        self.world
            .send_group(node, self.tag, envelope(APP, e, &ct))?;
        Ok(())
    }

    /// `node` proposes a self-update commit to the sequencer (the admin).
    pub fn propose(&mut self, node: usize) -> Result<()> {
        let i = self.peer(node)?;
        let out = self.peers[i].m.self_update()?;
        let e = self.peers[i].m.epoch();
        self.peers[i].pending = Some((out.commit.clone(), self.world.now()));
        self.send_proposal(i, e, out.commit)
    }

    fn send_proposal(&mut self, i: usize, e: u64, commit: Vec<u8>) -> Result<()> {
        let node = self.peers[i].node;
        let admin_id = self.world.node_id(self.admin);
        if node == self.admin {
            return self.on_delivery(node, admin_id, &envelope(PROPOSE, e, &commit));
        }
        refused_ok(
            self.world
                .send_unicast(node, admin_id, envelope(PROPOSE, e, &commit)),
        )
    }

    pub fn run_until(&mut self, t: Time) -> Result<()> {
        while self.world.next_time().is_some_and(|n| n <= t) {
            self.world.step()?;
            for d in self.world.take_deliveries() {
                self.on_delivery(d.node, d.src, &d.payload)?;
            }
            self.timers()?;
        }
        self.world.run_until(t)
    }

    fn timers(&mut self) -> Result<()> {
        let now = self.world.now();
        for i in 0..self.peers.len() {
            if let Some((c, at)) = self.peers[i].pending.clone()
                && now >= at + self.retry_after
            {
                // No verdict: resend the same proposal.
                let e = self.peers[i].m.epoch();
                self.peers[i].pending = Some((c.clone(), now));
                self.send_proposal(i, e, c)?;
            }
            if let Some(at) = self.peers[i].fetch_sent
                && now >= at + self.retry_after
            {
                self.fetch(i)?;
            }
        }
        Ok(())
    }

    fn fetch(&mut self, i: usize) -> Result<()> {
        self.fetches += 1;
        self.peers[i].fetch_sent = Some(self.world.now());
        let e = self.peers[i].m.epoch();
        let (node, admin_id) = (self.peers[i].node, self.world.node_id(self.admin));
        refused_ok(
            self.world
                .send_unicast(node, admin_id, envelope(FETCH, e, &[])),
        )
    }

    fn on_delivery(&mut self, node: usize, src: NodeId, payload: &[u8]) -> Result<()> {
        let Some((kind, e, body)) = open(payload) else {
            return Ok(());
        };
        let body = body.to_vec();
        let i = self.peer(node)?;
        match kind {
            PROPOSE if node == self.admin => {
                // Sequencer: the first commit for an epoch wins. A duplicate
                // or stale proposal gets the accepted log from its epoch,
                // so a proposer whose copy of the verdict was lost catches up.
                if self.accepted.contains_key(&e) || e != self.peers[i].m.epoch() {
                    if src != self.world.node_id(self.admin) {
                        self.send_log(src, e)?;
                    }
                    return Ok(());
                }
                self.accepted.insert(e, body.clone());
                self.accepted_count += 1;
                if src == self.world.node_id(self.admin) {
                    // Our own proposal: merge it rather than process it.
                    self.peers[i].pending = None;
                    self.peers[i].m.merge_pending()?;
                } else {
                    self.peers[i].m.process(&body)?;
                }
                self.world
                    .send_group(self.admin, self.tag, envelope(COMMIT, e, &body))?;
                self.release(i)?;
            }
            FETCH if node == self.admin => self.send_log(src, e)?,
            COMMIT => self.on_commit(i, e, body)?,
            APP => self.on_app(i, e, body)?,
            _ => {}
        }
        Ok(())
    }

    /// Send every accepted commit from epoch `e` on to `to`.
    fn send_log(&mut self, to: NodeId, e: u64) -> Result<()> {
        let log: Vec<(u64, Vec<u8>)> = self
            .accepted
            .range(e..)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        for (k, c) in log {
            refused_ok(
                self.world
                    .send_unicast(self.admin, to, envelope(COMMIT, k, &c)),
            )?;
        }
        Ok(())
    }

    fn on_commit(&mut self, i: usize, e: u64, commit: Vec<u8>) -> Result<()> {
        let cur = self.peers[i].m.epoch();
        if e < cur {
            return Ok(()); // already applied
        }
        if e > cur {
            self.hold(i, envelope(COMMIT, e, &commit))?;
            return Ok(());
        }
        match self.peers[i].pending.take() {
            Some((mine, _)) if mine == commit => self.peers[i].m.merge_pending()?,
            Some(_) => {
                // Lost the race: drop ours, apply the winner, rebuild.
                self.peers[i].m.discard_pending()?;
                self.peers[i].m.process(&commit)?;
                self.rebuilt += 1;
                let node = self.peers[i].node;
                self.release(i)?;
                return self.propose(node);
            }
            None => {
                self.peers[i].m.process(&commit)?;
            }
        }
        self.release(i)
    }

    fn on_app(&mut self, i: usize, e: u64, ct: Vec<u8>) -> Result<()> {
        ensure!(mls_epoch(&ct)? == e, "envelope epoch mismatch");
        if e > self.peers[i].m.epoch() {
            return self.hold(i, envelope(APP, e, &ct));
        }
        if let Processed::Application(p) = self.peers[i].m.process(&ct)? {
            self.peers[i].plaintexts.push(p);
        }
        Ok(())
    }

    fn hold(&mut self, i: usize, env: Vec<u8>) -> Result<()> {
        self.held_total += 1;
        self.peers[i].held.push(env);
        if self.peers[i].fetch_sent.is_none() {
            self.fetch(i)?;
        }
        Ok(())
    }

    /// Re-run held messages after our epoch advanced.
    fn release(&mut self, i: usize) -> Result<()> {
        let held = std::mem::take(&mut self.peers[i].held);
        if held.is_empty() {
            self.peers[i].fetch_sent = None;
        }
        for env in held {
            if let Some((kind, e, body)) = open(&env) {
                let body = body.to_vec();
                match kind {
                    COMMIT => self.on_commit(i, e, body)?,
                    APP => self.on_app(i, e, body)?,
                    _ => {}
                }
            }
        }
        if self.peers[i].held.is_empty() {
            self.peers[i].fetch_sent = None;
        }
        Ok(())
    }
}

/// A bare world with every member of `net` subscribed to one group rooted
/// at `roots`, settled for 300 s. Payloads are opaque (routing tests).
pub fn group_world(net: &Net, roots: &[usize], cfg: SimConfig) -> Result<(World, GroupTag)> {
    let mut w = routed_world(net, roots, cfg)?;
    let base = w.now() as f64 / SEC as f64;
    let tag = tag_for(&w, net.source);
    for (k, &m) in net.members.iter().enumerate() {
        w.run_until(s(base + 10.0 * k as f64))?;
        w.subscribe(m, tag, roots, Some(w.subscribe_cap(net.source, m)))?;
    }
    w.run_until(s(base + 300.0))?;
    Ok((w, tag))
}
