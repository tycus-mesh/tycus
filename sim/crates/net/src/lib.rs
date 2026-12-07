//! In-process network model: members, a replicated ciphertext store, network
//! partitions, and the commit-ordering rule.
//!
//! Delivery is pull-based: a member calls [`Network::sync`] to fetch every
//! envelope visible to it that it has not seen yet, in store-sequence order.
//! A partition splits members into sides; each side writes to its own replica
//! "site" and only sees the sites it can reach. Healing merges every site.

use std::collections::{BTreeMap, BTreeSet};

use bench_core::{
    CommitOut, GroupCfg, MessageKind, MlsMember, Processed, Result, anyhow, bail, ensure,
};
use store::{Envelope, NewEnvelope, Store};

/// How concurrent commits are resolved.
#[derive(Clone, Debug)]
pub enum Ordering {
    /// Every member applies its own commit immediately and broadcasts it.
    /// This is what a naive decentralized design does; it forks under partition.
    None,
    /// A per-group sequencer, co-located with `host`'s home node, accepts the
    /// first commit for each epoch and rejects the rest. Members that cannot
    /// reach it queue their intent until they can.
    Sequencer { host: String },
}

/// What a member wants to change. Kept as intent (not as a built commit) so it
/// can be rebuilt against a newer epoch after losing a race.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    Add(String),
    Remove(Vec<String>),
    Update,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitResult {
    Accepted {
        seq: i64,
        from_epoch: u64,
    },
    /// Sequencer unreachable; intent queued for [`Network::flush_queued`].
    Queued,
    /// Another commit already won `epoch`; the pending commit was discarded.
    Conflict {
        epoch: u64,
        winner_seq: i64,
    },
    /// The intent no longer changes anything (e.g. the member is already gone).
    Noop,
}

/// A commit that has been built but not yet submitted for ordering.
pub struct Prepared {
    pub name: String,
    pub intent: Intent,
    pub from_epoch: u64,
    pub out: CommitOut,
    /// Name of the member being added, if any (the Welcome recipient).
    pub joiner: Option<String>,
    /// KeyPackage taken from the directory for the joiner. Returned to the
    /// directory if the commit is not accepted, so the intent can be rebuilt.
    key_package: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct Delivery {
    pub seq: i64,
    pub sender: String,
    pub kind: MessageKind,
    pub epoch: u64,
    pub result: std::result::Result<Processed, String>,
}

impl Delivery {
    pub fn plaintext(&self) -> Option<&[u8]> {
        match &self.result {
            Ok(Processed::Application(p)) => Some(p),
            _ => None,
        }
    }
}

/// Direction of a hop through a constrained link, relative to the member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Uplink,
    Downlink,
}

/// Transform applied to every message crossing a member's last hop (e.g. a
/// LoRa link). Gets the member's current epoch for header (de)compression and
/// returns the bytes as received on the other side.
pub type Relay = Box<dyn FnMut(Direction, MessageKind, u64, &[u8]) -> Result<Vec<u8>>>;

pub struct Node<M> {
    pub member: M,
    pub online: bool,
    seen: BTreeSet<i64>,
    pub log: Vec<Delivery>,
    relay: Option<Relay>,
}

pub struct Network<M: MlsMember> {
    group: Vec<u8>,
    store: Store,
    nodes: BTreeMap<String, Node<M>>,
    ordering: Ordering,
    /// Sequencer state: epoch -> seq of the commit that won it.
    accepted: BTreeMap<u64, i64>,
    /// `None` when healed; otherwise member -> site id of its side.
    sides: Option<BTreeMap<String, u32>>,
    /// Sites every member can see (0 plus every site merged by a heal).
    merged_sites: Vec<u32>,
    next_site: u32,
    queued: Vec<(String, Intent)>,
    cfg: GroupCfg,
}

impl<M: MlsMember> Network<M> {
    pub fn new(group: Vec<u8>, store: Store, ordering: Ordering, cfg: GroupCfg) -> Self {
        Self {
            group,
            store,
            nodes: BTreeMap::new(),
            ordering,
            accepted: BTreeMap::new(),
            sides: None,
            merged_sites: vec![0],
            next_site: 1,
            queued: Vec::new(),
            cfg,
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn group_id(&self) -> &[u8] {
        &self.group
    }

    pub fn add_node(&mut self, member: M) -> Result<()> {
        let name = member.name().to_owned();
        ensure!(!self.nodes.contains_key(&name), "duplicate node {name}");
        self.nodes.insert(
            name,
            Node {
                member,
                online: true,
                seen: BTreeSet::new(),
                log: Vec::new(),
                relay: None,
            },
        );
        Ok(())
    }

    pub fn node(&self, name: &str) -> Result<&Node<M>> {
        self.nodes
            .get(name)
            .ok_or_else(|| anyhow!("no node {name}"))
    }

    pub fn node_mut(&mut self, name: &str) -> Result<&mut Node<M>> {
        self.nodes
            .get_mut(name)
            .ok_or_else(|| anyhow!("no node {name}"))
    }

    pub fn member(&self, name: &str) -> Result<&M> {
        Ok(&self.node(name)?.member)
    }

    pub fn names(&self) -> Vec<String> {
        self.nodes.keys().cloned().collect()
    }

    /// Route all of `name`'s traffic through `relay`.
    pub fn set_relay(&mut self, name: &str, relay: Relay) -> Result<()> {
        self.node_mut(name)?.relay = Some(relay);
        Ok(())
    }

    pub fn set_online(&mut self, name: &str, online: bool) -> Result<()> {
        self.node_mut(name)?.online = online;
        Ok(())
    }

    fn require_online(&self, name: &str) -> Result<()> {
        ensure!(self.node(name)?.online, "{name} is offline");
        Ok(())
    }

    // ---- partitions -------------------------------------------------------

    /// Split members into isolated sides. Every node must appear exactly once.
    pub fn partition(&mut self, sides: &[&[&str]]) -> Result<()> {
        ensure!(self.sides.is_none(), "already partitioned; heal first");
        let mut map = BTreeMap::new();
        for side in sides {
            let site = self.next_site;
            self.next_site += 1;
            for name in *side {
                self.node(name)?;
                ensure!(
                    map.insert((*name).to_owned(), site).is_none(),
                    "{name} listed twice"
                );
            }
        }
        ensure!(
            map.len() == self.nodes.len(),
            "every node must be assigned to a side"
        );
        self.sides = Some(map);
        Ok(())
    }

    /// Reconnect everyone; all replica sites become visible to all members.
    pub fn heal(&mut self) {
        if let Some(sides) = self.sides.take() {
            let mut sites: BTreeSet<u32> = self.merged_sites.iter().copied().collect();
            sites.extend(sides.values().copied());
            self.merged_sites = sites.into_iter().collect();
        }
    }

    fn site_of(&self, name: &str) -> u32 {
        self.sides
            .as_ref()
            .and_then(|s| s.get(name).copied())
            .unwrap_or(0)
    }

    fn visible_sites(&self, name: &str) -> Vec<u32> {
        let mut v = self.merged_sites.clone();
        if let Some(site) = self.sides.as_ref().and_then(|s| s.get(name)) {
            v.push(*site);
        }
        v
    }

    fn can_reach(&self, a: &str, b: &str) -> bool {
        match &self.sides {
            None => true,
            Some(s) => s.get(a) == s.get(b),
        }
    }

    /// The sequencer runs on `host`'s device: it must be online and on the
    /// same side of any partition.
    fn sequencer_reachable(&self, name: &str, host: &str) -> bool {
        self.nodes.get(host).is_some_and(|n| n.online) && self.can_reach(name, host)
    }

    /// Move the sequencer role to `host`. Models a cooperative (fenced)
    /// handoff: the new host inherits the record of accepted epochs, so it
    /// cannot accept a second commit for an epoch the old host already
    /// ordered. A handoff without that state is two sequencers, which is
    /// `Ordering::None` (S4).
    pub fn set_sequencer(&mut self, host: &str) -> Result<()> {
        self.node(host)?;
        ensure!(
            matches!(self.ordering, Ordering::Sequencer { .. }),
            "no sequencer to hand off"
        );
        self.ordering = Ordering::Sequencer {
            host: host.to_owned(),
        };
        Ok(())
    }

    // ---- messaging --------------------------------------------------------

    fn append(
        &self,
        sender: &str,
        epoch: u64,
        kind: MessageKind,
        recipient: Option<&str>,
        bytes: &[u8],
    ) -> Result<i64> {
        self.store.append(&NewEnvelope {
            group: &self.group,
            epoch,
            kind,
            sender,
            recipient,
            site: self.site_of(sender),
            bytes,
        })
    }

    /// Publish a fresh KeyPackage for `name` to the directory.
    pub fn publish_key_package(&mut self, name: &str) -> Result<()> {
        let node = self.node_mut(name)?;
        let mut kp = node.member.key_package()?;
        if let Some(relay) = node.relay.as_mut() {
            kp = relay(Direction::Uplink, MessageKind::KeyPackage, 0, &kp)?;
        }
        self.store.put_key_package(name, &kp)
    }

    pub fn create_group(&mut self, name: &str) -> Result<()> {
        let group = self.group.clone();
        self.node_mut(name)?.member.create_group(&group)
    }

    /// Encrypt and store an application message. Returns its sequence number.
    pub fn send(&mut self, name: &str, plaintext: &[u8]) -> Result<i64> {
        self.require_online(name)?;
        let node = self.node_mut(name)?;
        let epoch = node.member.epoch();
        let mut ct = node.member.encrypt(plaintext)?;
        if let Some(relay) = node.relay.as_mut() {
            ct = relay(Direction::Uplink, MessageKind::Application, epoch, &ct)?;
        }
        self.append(name, epoch, MessageKind::Application, None, &ct)
    }

    /// Build a commit for `intent` against `name`'s current epoch without
    /// submitting it. Returns `None` if the intent is a no-op.
    pub fn prepare(&mut self, name: &str, intent: Intent) -> Result<Option<Prepared>> {
        self.require_online(name)?;
        let mut key_package = None;
        let (out, joiner) = match &intent {
            Intent::Add(joiner) => {
                if self.member(name)?.roster().contains(joiner) {
                    return Ok(None);
                }
                let kp = self
                    .store
                    .take_key_package(joiner)?
                    .ok_or_else(|| anyhow!("no key package for {joiner}"))?;
                let out = match self.node_mut(name)?.member.add(std::slice::from_ref(&kp)) {
                    Ok(out) => out,
                    Err(e) => {
                        self.store.put_key_package(joiner, &kp)?;
                        return Err(e);
                    }
                };
                key_package = Some(kp);
                (out, Some(joiner.clone()))
            }
            Intent::Remove(targets) => {
                let roster = self.member(name)?.roster();
                let live: Vec<&str> = targets
                    .iter()
                    .filter(|t| roster.contains(t))
                    .map(String::as_str)
                    .collect();
                if live.is_empty() {
                    return Ok(None);
                }
                (self.node_mut(name)?.member.remove(&live)?, None)
            }
            Intent::Update => (self.node_mut(name)?.member.self_update()?, None),
        };
        Ok(Some(Prepared {
            name: name.to_owned(),
            intent,
            from_epoch: self.member(name)?.epoch(),
            out,
            joiner,
            key_package,
        }))
    }

    /// Submit a prepared commit to the ordering rule.
    pub fn submit(&mut self, p: Prepared) -> Result<CommitResult> {
        self.require_online(&p.name)?;
        if let Ordering::Sequencer { host } = &self.ordering {
            if !self.sequencer_reachable(&p.name, host) {
                self.reject(&p)?;
                self.queued.push((p.name, p.intent));
                return Ok(CommitResult::Queued);
            }
            if let Some(&winner_seq) = self.accepted.get(&p.from_epoch) {
                self.reject(&p)?;
                return Ok(CommitResult::Conflict {
                    epoch: p.from_epoch,
                    winner_seq,
                });
            }
        }
        let seq = self.append(
            &p.name,
            p.from_epoch,
            MessageKind::Commit,
            None,
            &p.out.commit,
        )?;
        if matches!(self.ordering, Ordering::Sequencer { .. }) {
            self.accepted.insert(p.from_epoch, seq);
        }
        self.node_mut(&p.name)?.member.merge_pending()?;
        if let (Some(joiner), Some(welcome)) = (&p.joiner, &p.out.welcome) {
            let epoch = self.member(&p.name)?.epoch();
            self.append(&p.name, epoch, MessageKind::Welcome, Some(joiner), welcome)?;
            if !self.cfg.ratchet_tree_in_welcome {
                let tree = self.member(&p.name)?.export_tree()?;
                self.append(
                    &p.name,
                    epoch,
                    MessageKind::RatchetTree,
                    Some(joiner),
                    &tree,
                )?;
            }
        }
        Ok(CommitResult::Accepted {
            seq,
            from_epoch: p.from_epoch,
        })
    }

    /// Undo a prepared commit that was not accepted.
    fn reject(&mut self, p: &Prepared) -> Result<()> {
        self.node_mut(&p.name)?.member.discard_pending()?;
        if let (Some(joiner), Some(kp)) = (&p.joiner, &p.key_package) {
            self.store.put_key_package(joiner, kp)?;
        }
        Ok(())
    }

    /// Prepare and submit in one step.
    pub fn commit(&mut self, name: &str, intent: Intent) -> Result<CommitResult> {
        match self.prepare(name, intent)? {
            Some(p) => self.submit(p),
            None => Ok(CommitResult::Noop),
        }
    }

    /// Commit with the "pull, rebuild, resubmit" loop a client runs after
    /// losing a race. Gives up after `max_attempts` conflicts.
    pub fn commit_with_retry(
        &mut self,
        name: &str,
        intent: Intent,
        max_attempts: usize,
    ) -> Result<(CommitResult, usize)> {
        for attempt in 1..=max_attempts {
            self.sync(name)?;
            match self.commit(name, intent.clone())? {
                CommitResult::Conflict { .. } => continue,
                other => return Ok((other, attempt)),
            }
        }
        bail!("{name}: commit still conflicting after {max_attempts} attempts")
    }

    /// Re-run queued intents whose sequencer is now reachable.
    pub fn flush_queued(&mut self) -> Result<Vec<(String, CommitResult, usize)>> {
        let queued = std::mem::take(&mut self.queued);
        let mut results = Vec::new();
        for (name, intent) in queued {
            let (r, attempts) = self.commit_with_retry(&name, intent, 5)?;
            results.push((name, r, attempts));
        }
        Ok(results)
    }

    pub fn queued(&self) -> &[(String, Intent)] {
        &self.queued
    }

    /// Publish `name`'s current GroupInfo (and the ratchet tree, when it is
    /// not embedded) so others can join by external commit. Returns the
    /// GroupInfo size and the out-of-band tree size (0 if embedded).
    pub fn publish_group_info(&mut self, name: &str) -> Result<(usize, usize)> {
        self.require_online(name)?;
        let m = self.member(name)?;
        let (epoch, gi) = (m.epoch(), m.group_info()?);
        let tree = if self.cfg.ratchet_tree_in_welcome {
            None
        } else {
            Some(m.export_tree()?)
        };
        self.append(name, epoch, MessageKind::GroupInfo, None, &gi)?;
        if let Some(t) = &tree {
            self.append(name, epoch, MessageKind::RatchetTree, None, t)?;
        }
        Ok((gi.len(), tree.map_or(0, |t| t.len())))
    }

    /// `name` abandons its current group state (e.g. a losing fork) and joins
    /// the state described by the latest GroupInfo that `publisher` wrote and
    /// `name` can see, by external commit. Everything stored before the
    /// commit predates the new membership and is marked seen. Returns the
    /// commit size.
    ///
    /// Under a sequencer the external commit is ordered like any other.
    pub fn rejoin_external(&mut self, name: &str, publisher: &str) -> Result<usize> {
        self.require_online(name)?;
        let envelopes = self
            .store
            .envelopes(&self.group, &self.visible_sites(name))?;
        let (gi, tree) = latest_group_info(&envelopes, publisher)
            .ok_or_else(|| anyhow!("{name} sees no GroupInfo from {publisher}"))?;
        let from_epoch = gi.epoch;
        if let Ordering::Sequencer { host } = &self.ordering {
            ensure!(
                self.sequencer_reachable(name, host),
                "{name}: sequencer unreachable"
            );
            ensure!(
                !self.accepted.contains_key(&from_epoch),
                "{name}: epoch {from_epoch} already ordered; fetch a newer GroupInfo"
            );
        }
        let commit = self
            .node_mut(name)?
            .member
            .join_external(&gi.bytes, tree.map(|t| t.bytes.as_slice()))?;
        let seq = self.append(name, from_epoch, MessageKind::Commit, None, &commit)?;
        if matches!(self.ordering, Ordering::Sequencer { .. }) {
            self.accepted.insert(from_epoch, seq);
        }
        let node = self.node_mut(name)?;
        node.seen.extend(envelopes.iter().map(|e| e.seq));
        node.seen.insert(seq);
        Ok(commit.len())
    }

    /// Fetch and process every envelope visible to `name` that it hasn't seen.
    pub fn sync(&mut self, name: &str) -> Result<Vec<Delivery>> {
        self.require_online(name)?;
        let sites = self.visible_sites(name);
        let envelopes = self.store.envelopes(&self.group, &sites)?;
        let node = self
            .nodes
            .get_mut(name)
            .ok_or_else(|| anyhow!("no node {name}"))?;
        let mut new = Vec::new();
        let hop = |node: &mut Node<M>, kind: MessageKind, bytes: &[u8]| -> Result<Vec<u8>> {
            let epoch = node.member.epoch();
            match node.relay.as_mut() {
                Some(relay) => relay(Direction::Downlink, kind, epoch, bytes),
                None => Ok(bytes.to_vec()),
            }
        };
        for (i, e) in envelopes.iter().enumerate() {
            if !node.seen.insert(e.seq) || e.sender == name {
                continue;
            }
            if e.recipient.as_deref().is_some_and(|r| r != name) {
                continue;
            }
            let result = match e.kind {
                MessageKind::KeyPackage | MessageKind::RatchetTree | MessageKind::GroupInfo => {
                    continue;
                }
                MessageKind::Welcome => {
                    if node.member.in_group() {
                        continue;
                    }
                    let welcome = hop(node, MessageKind::Welcome, &e.bytes)?;
                    let tree = find_tree(&envelopes[i + 1..], e, name)
                        .map(|t| hop(node, MessageKind::RatchetTree, t))
                        .transpose()?;
                    let r = node.member.join(&welcome, tree.as_deref());
                    if r.is_ok() {
                        // Everything before the Welcome predates our membership.
                        node.seen
                            .extend(envelopes.iter().map(|x| x.seq).filter(|s| *s < e.seq));
                    }
                    r.map(|()| Processed::CommitMerged {
                        epoch: node.member.epoch(),
                    })
                    .map_err(|err| format!("{err:#}"))
                }
                MessageKind::Commit | MessageKind::Application => {
                    if !node.member.in_group() {
                        continue;
                    }
                    let bytes = hop(node, e.kind, &e.bytes)?;
                    node.member
                        .process(&bytes)
                        .map_err(|err| format!("{err:#}"))
                }
            };
            new.push(Delivery {
                seq: e.seq,
                sender: e.sender.clone(),
                kind: e.kind,
                epoch: e.epoch,
                result,
            });
        }
        node.log.extend(new.iter().cloned());
        Ok(new)
    }

    /// Sync every online member, repeating until nothing new arrives.
    pub fn sync_all(&mut self) -> Result<()> {
        loop {
            let mut any = false;
            for name in self.names() {
                if self.node(&name)?.online {
                    any |= !self.sync(&name)?.is_empty();
                }
            }
            if !any {
                return Ok(());
            }
        }
    }

    /// Members that are in the group, grouped by (epoch, authenticator).
    /// One entry means everyone agrees on the group state.
    pub fn views(&self) -> BTreeMap<(u64, Vec<u8>), Vec<String>> {
        let mut v: BTreeMap<(u64, Vec<u8>), Vec<String>> = BTreeMap::new();
        for (name, node) in &self.nodes {
            if node.member.in_group() {
                v.entry((node.member.epoch(), node.member.epoch_authenticator()))
                    .or_default()
                    .push(name.clone());
            }
        }
        v
    }

    pub fn raw_envelopes(&self) -> Result<Vec<Envelope>> {
        let mut sites = self.merged_sites.clone();
        sites.extend(1..self.next_site);
        self.store.envelopes(&self.group, &sites)
    }
}

fn find_tree<'a>(after: &'a [Envelope], welcome: &Envelope, name: &str) -> Option<&'a [u8]> {
    after
        .iter()
        .find(|t| {
            t.kind == MessageKind::RatchetTree
                && t.sender == welcome.sender
                && t.recipient.as_deref() == Some(name)
        })
        .map(|t| t.bytes.as_slice())
}

/// The newest GroupInfo from `publisher`, plus the out-of-band tree written
/// right after it (if any).
fn latest_group_info<'a>(
    envelopes: &'a [Envelope],
    publisher: &str,
) -> Option<(&'a Envelope, Option<&'a Envelope>)> {
    let i = envelopes
        .iter()
        .rposition(|e| e.kind == MessageKind::GroupInfo && e.sender == publisher)?;
    let tree = envelopes.get(i + 1).filter(|t| {
        t.kind == MessageKind::RatchetTree && t.sender == publisher && t.recipient.is_none()
    });
    Some((&envelopes[i], tree))
}
