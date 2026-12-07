//! The daemon's links, by number: one per neighbor over an interface,
//! configured, enrolled, or stored when an admitted node first dialed us
//! (`Daemon::on_inbound`). Numbers are this run's only: no stored row
//! names a link by number (enrolled peers name it by interface and peer;
//! the outbox and the core's rows name neighbors by node id).
//!
//! Each link is one of the core's paths ([`Link::path`]): a core link and
//! the neighbor's address on it. A stream link (QUIC) is a core link of
//! its own, with its one neighbor at [`STREAM_ADDR`]. A datagram
//! interface (radio) is one core link carrying every neighbor bound on
//! it, each at its own address, so that the core sends one message to
//! several of them as one transmission. A radio link is a path only while
//! its neighbor's address is bound ([`Link::bound`]); its record is
//! stored when the neighbor is first bound (`Daemon::on_bound`), so that
//! what is owed to it, and its branches, survive a restart as a QUIC
//! neighbor's do.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use mesh_core::msg::{CAP_LEN, CAP_REF_LEN};
use mesh_core::{Addr, Path as CorePath};

use crate::config::{InterfaceId, LinkId, NodeConfig};
use crate::hop::MAX_MESSAGE;
use crate::store::Store;
use mesh_core::Time;

/// A QUIC link: one reliable, ordered stream per hop message.
const QUIC_CAPS: mesh_link::LinkCaps = mesh_link::LinkCaps {
    mtu: MAX_MESSAGE,
    overhead: 0,
    broadcast: false,
    reliable: true,
    ordered: true,
    kind: mesh_link::LinkKind::Stream,
};

/// The address of a stream link's one neighbor on its core link.
pub(super) const STREAM_ADDR: Addr = 0;

/// A neighbor over one interface: a configured peer, or one enrolled at
/// run time. Its index in `Daemon::links` is its link number.
#[derive(Clone, Debug)]
pub struct Link {
    pub info: mesh_link::LinkInfo,
    /// The core's path to the neighbor that this link is (core link,
    /// address): what the core's path table and transmissions name it by.
    pub path: CorePath,
    /// Whether `path` is one of the core's paths: always for a stream
    /// link; for a datagram link, while its neighbor is bound at the
    /// address `path` names (`Daemon::on_bound`).
    pub bound: bool,
    pub name: String,
    pub addr: Option<mesh_core::Host>,
    /// This node dials it (the other side accepts).
    pub dial: bool,
    /// A gateway this node chose to dial: an enrolled peer it dials that
    /// isn't its inviter (spec/enroll.md §6). Derived from its record.
    pub gateway: bool,
    /// Its cost as a path to the neighbor (estimated ms to carry one full
    /// 255 B frame): the neighbor's transmissions take its cheapest live
    /// link.
    pub cost: u32,
}

impl Link {
    /// A QUIC link. Its core link, one of its own, is numbered when the
    /// link is: by `load_links` or `Daemon::add_link`
    /// ([`Link::own_core_link`]); 0 until then.
    pub(super) fn quic(id: LinkId, name: String) -> Self {
        Self {
            info: mesh_link::LinkInfo {
                id,
                caps: QUIC_CAPS,
            },
            path: (0, STREAM_ADDR),
            bound: true,
            name,
            addr: None,
            dial: false,
            gateway: false,
            cost: crate::config::QUIC_COST,
        }
    }

    /// A LoRa link to a neighbor bound on that interface: no path until
    /// the address it is bound at is known. Its core link is the
    /// interface's ([`Link::own_core_link`]).
    pub(super) fn radio(id: LinkId, name: String, cost: u32) -> Self {
        Self {
            info: mesh_link::LinkInfo {
                id,
                // What one transfer to one receiver carries is checked
                // against the frame room left after the tag.
                caps: mesh_link::LinkCaps {
                    mtu: mesh_link::LORA_CAPS.mtu - mesh_link::auth::TagLen::RADIO.bytes(),
                    ..mesh_link::LORA_CAPS
                },
            },
            path: (0, STREAM_ADDR),
            bound: false,
            name,
            addr: None,
            dial: false,
            gateway: false,
            cost,
        }
    }

    pub fn id(&self) -> &LinkId {
        &self.info.id
    }

    /// The neighbor's node id.
    pub fn peer(&self) -> [u8; 16] {
        self.info.id.peer.0
    }

    /// A stream link (QUIC): attempts go out per neighbor, each with its
    /// own reply. Otherwise a datagram link, whose interface carries one
    /// transfer at a time (`Daemon::dispatch`).
    pub fn is_stream(&self) -> bool {
        self.info.caps.kind == mesh_link::LinkKind::Stream
    }

    /// Whether a queued message of `len` bytes can go out over this link.
    /// A stream link takes a message up to its `mtu`. A datagram link
    /// takes what one transfer to one receiver carries, its `mtu` being
    /// the frame room left after the tag. A message whose capability
    /// reference the neighbor refuses is sent again with the full
    /// capability (`NetNode::ref_rejected`), so room for that is kept.
    pub fn takes(&self, len: usize) -> bool {
        let caps = self.info.caps;
        if self.is_stream() {
            return len <= caps.mtu;
        }
        // Net v5 `CompactRef` omits `dest` (16 B), `auth.public` (32 B), and
        // replaces the full capability with an 8 B reference (114 B saved) ->
        // 162 B total expansion on `UnknownCapRef` repair.
        mesh_link::DatagramCodec(caps).fits(
            1,
            len + (CAP_LEN - CAP_REF_LEN + 16 + mesh_core::msg::PUB_LEN),
        )
    }
}

/// A LoRa interface the daemon runs: its name and its settings, resolved
/// from its line ([`crate::config::NodeConfig::resolve_lora`]).
#[derive(Clone, Debug)]
pub(super) struct Lora {
    pub id: InterfaceId,
    pub settings: crate::config::LoraSettings,
}

/// The node's LoRa interfaces, by core link number. A LinkHello arrives
/// on an interface before any link to its sender exists, so the number is
/// the interface's, not its links'. Numbers are given as the interfaces
/// are made, at start and when one is added while the node runs, and are
/// never given twice in a run ([`CoreNumbers`]).
pub(super) type LoraCores = BTreeMap<usize, Lora>;

/// The core link number of datagram (LoRa) interface `iface`.
pub(super) fn datagram_core(lora: &LoraCores, iface: &InterfaceId) -> Option<usize> {
    lora.iter().find(|(_, l)| l.id == *iface).map(|(c, _)| *c)
}

/// The cost of a path over interface `iface` (estimated ms to carry one
/// full 255 B frame): a LoRa interface's from its settings, a QUIC
/// interface's from its line.
pub(super) fn iface_cost(cfg: &NodeConfig, lora: &LoraCores, iface: &InterfaceId) -> u32 {
    match datagram_core(lora, iface) {
        Some(core) => lora[&core].settings.cost,
        None => match cfg.interface(iface) {
            Some(crate::config::Interface::Quic(q)) => q.cost,
            _ => crate::config::QUIC_COST,
        },
    }
}

/// Where core link numbers come from: the next one never given in this
/// run. They are this run's only (stored state names interfaces and
/// neighbors, not numbers), and one that is never reused can't be
/// confused with an interface removed while the node runs.
#[derive(Debug, Default)]
pub(super) struct CoreNumbers(usize);

impl CoreNumbers {
    pub(super) fn take(&mut self) -> usize {
        self.0 += 1;
        self.0 - 1
    }
}

impl Link {
    /// Number the core link of a link joining the daemon's links, the one
    /// place a link's core link number is set. A datagram link takes its
    /// interface's ([`datagram_core`]); a stream link takes a number of
    /// its own from `numbers`. The address stays as the link was made with
    /// ([`STREAM_ADDR`] for a stream link; a datagram link's is set when
    /// its neighbor is bound).
    pub(super) fn own_core_link(&mut self, lora: &LoraCores, numbers: &mut CoreNumbers) {
        if !self.is_stream()
            && let Some(core) = datagram_core(lora, &self.id().iface)
        {
            self.path.0 = core;
            return;
        }
        self.path.0 = numbers.take();
    }
}

/// The links this node runs, by number: configured peers and enrolled
/// ones, numbered in (interface, peer) order for this run.
///
/// Work is never silently orphaned. Startup is refused when stored state
/// names an interface this configuration lacks (enrolled peers on it: a
/// rename needs `node rename-interface`), or a neighbor has no link left
/// (its peer lines removed) while transmissions to it are still owed
/// (unexpired at `now`, on the node clock). Pending transmissions name
/// their neighbor only, so they follow it to whatever interface reaches
/// it.
pub(super) fn load_links(
    store: &mut Store,
    cfg: &NodeConfig,
    lora: &LoraCores,
    numbers: &mut CoreNumbers,
    dir: &Path,
    now: Time,
) -> Result<Vec<Link>> {
    // Stored links are QUIC links on QUIC interfaces, radio neighbors
    // once bound on LoRa ones.
    let configured = |i: &InterfaceId| cfg.interface(i).is_some();
    let radio = |i: &InterfaceId| datagram_core(lora, i).is_some();
    let cost = |i: &InterfaceId| iface_cost(cfg, lora, i);
    let mut wanted: BTreeMap<LinkId, Link> = BTreeMap::new();
    for p in &cfg.peers {
        let mut l = Link::quic(p.link(), p.name.clone());
        l.addr = Some(p.addr.clone());
        l.cost = cost(&p.iface);
        // A configured peer is always dialed. If it dials us too, the link
        // is configured on both sides and never comes up (spec/net.md,
        // Connection).
        l.dial = true;
        wanted.insert(p.link(), l);
    }
    let enrolled = store.peers()?;
    let work = store.outstanding(now)?;

    // State under an interface that isn't configured.
    let mut unknown: BTreeMap<&InterfaceId, usize> = BTreeMap::new();
    for p in enrolled.iter().filter(|p| !configured(&p.link.iface)) {
        *unknown.entry(&p.link.iface).or_default() += 1;
    }
    if let Some((iface, _)) = unknown.first_key_value() {
        let what: Vec<String> = unknown
            .iter()
            .map(|(i, peers)| format!("{i}: {peers} enrolled peers"))
            .collect();
        bail!(
            "stored state names interfaces this configuration lacks ({}). \
             If an interface was renamed, stop the node and run \
             `node rename-interface {} {iface} <new name> [<config>]` to move its state; \
             the node does not start links that would orphan it",
            what.join("; "),
            dir.display()
        );
    }

    for p in enrolled {
        // A peer stored only because it dialed us (no address, not dialed)
        // says nothing a peer line doesn't: the peer line wins.
        let inbound_only = !p.dial && p.addr.is_none();
        if inbound_only && wanted.contains_key(&p.link) {
            continue;
        }
        ensure!(
            !wanted.contains_key(&p.link),
            "peer {} is both configured and enrolled on interface {}: remove its peer line",
            p.link.peer,
            p.link.iface
        );
        if radio(&p.link.iface) {
            let l = Link::radio(p.link.clone(), p.name, cost(&p.link.iface));
            wanted.insert(p.link, l);
            continue;
        }
        let mut l = Link::quic(p.link.clone(), p.name);
        l.cost = cost(&p.link.iface);
        l.addr = p.addr;
        l.dial = p.dial;
        l.gateway = p.dial && !p.inviter;
        wanted.insert(p.link, l);
    }

    // A neighbor with no link left while work is owed to it.
    let removed: Vec<String> = work
        .iter()
        .filter(|(p, _)| !wanted.keys().any(|l| l.peer == **p))
        .map(|(p, (n, last))| {
            format!("{p} ({n} pending transmissions, owed until node-clock second {last})")
        })
        .collect();
    ensure!(
        removed.is_empty(),
        "peers removed from the configuration still have work owed: {}. \
         Restore their peer lines until it is delivered or expires",
        removed.join("; ")
    );

    let mut links: Vec<Link> = Vec::new();
    for mut l in wanted.into_values() {
        l.own_core_link(lora, numbers);
        links.push(l);
    }
    Ok(links)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerId, hex};
    use crate::store::{OutboxEntry, PeerRow};
    use link_sched as ls;
    use mesh_core::{MsgId, MsgKey, NodeId, Time};

    fn cfg(iface: &str, peers: &[u8]) -> NodeConfig {
        let mut t = format!("name me\ninterface {iface} quic 127.0.0.1:1\n");
        for p in peers {
            t += &format!(
                "peer p{p} {} {iface} 127.0.0.1:{}\n",
                hex(&[*p; 16]),
                100 + u16::from(*p)
            );
        }
        NodeConfig::parse(&t).unwrap()
    }

    fn link(iface: &str, p: u8) -> LinkId {
        LinkId::new(InterfaceId::new(iface).unwrap(), PeerId([p; 16]))
    }

    /// (number, peer byte) per link.
    fn load(s: &mut Store, c: &NodeConfig) -> Result<Vec<(usize, u8)>> {
        Ok(load_links(
            s,
            c,
            &LoraCores::new(),
            &mut CoreNumbers::default(),
            Path::new("/d"),
            0,
        )?
        .iter()
        .enumerate()
        .map(|(i, l)| (i, l.peer()[0]))
        .collect())
    }

    /// Queue one row owed to peer `n` (expiring far in the future).
    fn owe(s: &mut Store, n: u8) {
        s.step(|t| {
            t.outbox_insert(&OutboxEntry {
                id: ls::EntryId(u64::from(n)),
                peer: PeerId([n; 16]),
                key: MsgKey {
                    src: NodeId([9; 16]),
                    id: MsgId([n; 8]),
                },
                bytes: b"x".to_vec().into(),
                kind: ls::Kind::Data,
                stream: ls::Stream::Local,
                expires: i64::MAX as Time,
                attempts: 0,
                next_try: 0,
                state: ls::State::Pending,
            })
        })
        .unwrap();
    }

    #[test]
    fn links_are_numbered_by_link_not_by_peer_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        assert_eq!(
            load(&mut s, &cfg("lan", &[1, 2, 3])).unwrap(),
            vec![(0, 1), (1, 2), (2, 3)]
        );
        // Reordered: same numbers. A removed peer with nothing owed is
        // simply gone.
        assert_eq!(
            load(&mut s, &cfg("lan", &[3, 1, 2])).unwrap(),
            vec![(0, 1), (1, 2), (2, 3)]
        );
        assert_eq!(
            load(&mut s, &cfg("lan", &[2, 4])).unwrap(),
            vec![(0, 2), (1, 4)]
        );
    }

    #[test]
    fn startup_never_orphans_owed_work() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        load(&mut s, &cfg("lan", &[1, 2])).unwrap();
        owe(&mut s, 2);
        // Removing peer 2, owed work: refused, naming it.
        let e = format!("{:#}", load(&mut s, &cfg("lan", &[1])).unwrap_err());
        assert!(
            e.contains("still have work owed") && e.contains(&hex(&[2; 16])),
            "{e}"
        );
        // The work names the neighbor, not an interface: renaming the
        // interface (or moving the peer to another) orphans nothing.
        assert_eq!(
            load(&mut s, &cfg("wan", &[2, 1])).unwrap(),
            vec![(0, 1), (1, 2)]
        );
    }

    #[test]
    fn enrolled_peers_bind_their_interface() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        let enrolled = link("lan", 7);
        s.step(|t| {
            t.add_peer(&PeerRow {
                link: enrolled.clone(),
                name: "e".into(),
                addr: None,
                dial: true,
                inviter: true,
            })
        })
        .unwrap();
        assert_eq!(
            load(&mut s, &cfg("lan", &[1])).unwrap(),
            vec![(0, 1), (1, 7)]
        );
        // An enrolled peer is stored state on `lan`: renaming the
        // interface without the migration is refused, naming the command.
        let e = format!("{:#}", load(&mut s, &cfg("wan", &[1])).unwrap_err());
        assert!(
            e.contains("lan: 1 enrolled peers")
                && e.contains("node rename-interface /d lan <new name>"),
            "{e}"
        );
        // After the migration the links are all there.
        let (lan, wan) = (
            InterfaceId::new("lan").unwrap(),
            InterfaceId::new("wan").unwrap(),
        );
        assert_eq!(s.rename_interface(&lan, &wan).unwrap(), 1);
        assert_eq!(
            load(&mut s, &cfg("wan", &[1])).unwrap(),
            vec![(0, 1), (1, 7)]
        );
        s.rename_interface(&wan, &lan).unwrap();
        // Configured and enrolled at once is refused.
        let e = format!("{:#}", load(&mut s, &cfg("lan", &[7])).unwrap_err());
        assert!(e.contains("both configured and enrolled"), "{e}");
    }

    #[test]
    fn a_peer_line_replaces_a_peer_stored_only_because_it_dialed_us() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        // Stored when node 7 dialed us unannounced (`Daemon::on_inbound`).
        s.step(|t| {
            t.add_peer(&PeerRow {
                link: link("lan", 7),
                name: hex(&[7; 16]),
                addr: None,
                dial: false,
                inviter: false,
            })
        })
        .unwrap();
        assert_eq!(load(&mut s, &cfg("lan", &[])).unwrap(), vec![(0, 7)]);
        // Configured later: the peer line wins, and is dialed.
        let c = cfg("lan", &[7]);
        let links = load_links(
            &mut s,
            &c,
            &LoraCores::new(),
            &mut CoreNumbers::default(),
            Path::new("/d"),
            0,
        )
        .unwrap();
        assert_eq!(links.len(), 1);
        let l = &links[0];
        assert!(l.dial, "{l:?}");
        assert_eq!(l.name, "p7");
        assert!(l.addr.is_some());
    }

    /// A radio neighbor stored when it was first bound comes back as a
    /// link on its LoRa interface's core link (0, before the QUIC links'),
    /// with no path until it is bound again.
    #[test]
    fn a_stored_radio_neighbor_is_a_link_without_a_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        s.step(|t| {
            t.add_peer(&PeerRow {
                link: link("radio", 7),
                name: "radio-7".into(),
                addr: None,
                dial: false,
                inviter: false,
            })
        })
        .unwrap();
        let mut c = cfg("lan", &[1]);
        let lora = "interface radio lora /dev/null txp 14 addr 9 medium m cost 700\n";
        c = NodeConfig::parse(&(c.render() + lora)).unwrap();
        let settings = crate::config::LoraSettings {
            radio: rnode::RadioConfig {
                frequency_hz: 869_525_000,
                bandwidth_hz: 125_000,
                tx_power_dbm: 14,
                spreading_factor: 9,
                coding_rate: 5,
            },
            duty: 0.1,
            addr: 9,
            cost: 700,
            key: [0; 32],
        };
        // The radio took core link 0 as it was made, at start.
        let mut numbers = CoreNumbers::default();
        let lora = LoraCores::from([(
            numbers.take(),
            Lora {
                id: InterfaceId::new("radio").unwrap(),
                settings,
            },
        )]);
        let links = load_links(&mut s, &c, &lora, &mut numbers, Path::new("/d"), 0).unwrap();
        let radio = links.iter().find(|l| l.peer()[0] == 7).unwrap();
        assert!(!radio.is_stream() && !radio.bound && !radio.dial);
        assert_eq!((radio.path.0, radio.cost), (0, 700));
        let quic = links.iter().find(|l| l.peer()[0] == 1).unwrap();
        assert!(quic.bound);
        assert_eq!(quic.path.0, 1);
        assert_eq!(numbers.take(), 2, "never given twice");
        // The interface gone from the configuration: refused, as for QUIC.
        let e = format!(
            "{:#}",
            load_links(
                &mut s,
                &cfg("lan", &[1]),
                &LoraCores::new(),
                &mut CoreNumbers::default(),
                Path::new("/d"),
                0
            )
            .unwrap_err()
        );
        assert!(e.contains("radio: 1 enrolled peers"), "{e}");
    }

    #[test]
    fn configured_peers_are_always_dialed() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        // Whatever the ids: no id decides who dials.
        let c = cfg("lan", &[0, 9, 255]);
        let links = load_links(
            &mut s,
            &c,
            &LoraCores::new(),
            &mut CoreNumbers::default(),
            Path::new("/d"),
            0,
        )
        .unwrap();
        assert!(links.iter().all(|l| l.dial));
    }
}
