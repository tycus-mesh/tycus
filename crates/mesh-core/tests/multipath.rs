//! One neighbor reachable over several links (R3.2 track E): its state is
//! the neighbor's, whichever path carries it. Transmissions take the
//! cheapest live path; what a driver has queued for the neighbor names no
//! link, so when the path changes it goes out over the new one with
//! nothing withdrawn, offered again or regenerated; obligations and
//! capabilities sent hold over every path (permanent refusals are the
//! driver's scheduler's, per neighbor: link-sched's
//! `a_refusal_holds_over_every_link`); a branch survives a path going down
//! while another reaches the neighbor; and unicast never goes back to the
//! neighbor it came from, over any link.

use std::collections::{BTreeMap, BTreeSet};

use mesh_core::msg::{
    Capability, Crypto, Dest, Kind, Modelled, ModelledKey, NetMessage, Right, Signer,
};
use mesh_core::{
    Addr, CapPolicy, Class, Config, Defer, Env, GroupTag, IngressOutcome, Metrics, MsgId, MsgKey,
    NetNode, NodeId, Path, SEC, Time, Timer, Tree, TxRefusal, msg_id,
};
use rand::SeedableRng as _;
use rand::rngs::StdRng;

/// A transmission the core asked for: the path it named, and the bytes.
/// A driver's scheduler queues it for the neighbor at that path and
/// forgets the path.
#[derive(Clone, Debug)]
struct Queued {
    link: usize,
    addr: Addr,
    bytes: Vec<u8>,
}

struct TestEnv {
    now: Time,
    cfg: Config,
    rng: StdRng,
    metrics: Metrics,
    next: u64,
    /// Neighbor at each (link, address).
    at: BTreeMap<Path, NodeId>,
    /// Neighbors whose queue has no room.
    full: BTreeSet<NodeId>,
    /// Paths whose link never takes these messages.
    too_large: BTreeSet<Path>,
    /// Paths the driver has up.
    live: BTreeSet<Path>,
    /// Every transmission taken, in order.
    sent: Vec<Queued>,
    /// What is still queued (not yet handed to the neighbor), in order.
    queued: Vec<Queued>,
    key: ModelledKey,
}

impl TestEnv {
    fn new(cfg: Config) -> Self {
        Self {
            now: 1_000 * SEC,
            cfg,
            rng: StdRng::seed_from_u64(1),
            metrics: Metrics::default(),
            next: 0,
            at: BTreeMap::new(),
            full: BTreeSet::new(),
            too_large: BTreeSet::new(),
            live: BTreeSet::new(),
            sent: Vec::new(),
            queued: Vec::new(),
            // What these tests originate needs no signature, or is the
            // relay's.
            key: ModelledKey(NodeId::from_name("relay")),
        }
    }

    /// Data messages sent over `path`, by id.
    fn data_on(&self, path: Path) -> Vec<MsgId> {
        self.sent
            .iter()
            .filter(|q| (q.link, q.addr) == path)
            .filter_map(|q| NetMessage::decode(&q.bytes, &Modelled).ok())
            .filter(|m| m.kind == Kind::Data)
            .map(|m| m.id)
            .collect()
    }

    /// Data messages still queued for `peer`, by id, in queue order.
    fn queued_for(&self, peer: NodeId) -> Vec<MsgId> {
        self.queued
            .iter()
            .filter(|q| self.at.get(&(q.link, q.addr)) == Some(&peer))
            .filter_map(|q| NetMessage::decode(&q.bytes, &Modelled).ok())
            .filter(|m| m.kind == Kind::Data)
            .map(|m| m.id)
            .collect()
    }

    /// The path a driver sends what is queued for `peer` over now: the
    /// first of the core's paths to it that is up and takes the message.
    fn path_now(&self, n: &NetNode, peer: NodeId) -> Option<Path> {
        n.paths_in_order(peer)
            .into_iter()
            .find(|p| self.live.contains(p) && !self.too_large.contains(p))
    }

    fn up(&mut self, n: &mut NetNode, peer: NodeId, path: Path, cost: u32) {
        self.live.insert(path);
        n.path_up(self, peer, path, cost).unwrap();
    }

    fn down(&mut self, n: &mut NetNode, peer: NodeId, path: Path) {
        self.live.remove(&path);
        n.path_down(self, peer, path).unwrap();
    }
}

impl Env for TestEnv {
    fn now(&self) -> Time {
        self.now
    }
    fn config(&self) -> &Config {
        &self.cfg
    }
    fn rng(&mut self) -> &mut dyn rand::RngCore {
        &mut self.rng
    }
    fn metrics(&mut self) -> &mut Metrics {
        &mut self.metrics
    }
    fn next_msg(&mut self) -> u64 {
        self.next += 1;
        self.next
    }
    fn transmit(
        &mut self,
        link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
        _class: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        let mut refused = Vec::new();
        for a in rx {
            if self.full.contains(&self.at[&(link, a)]) {
                refused.push((a, TxRefusal::Full));
            } else if self.too_large.contains(&(link, a)) {
                refused.push((a, TxRefusal::TooLarge));
            } else {
                let q = Queued {
                    link,
                    addr: a,
                    bytes: bytes.clone(),
                };
                self.sent.push(q.clone());
                self.queued.push(q);
            }
        }
        refused
    }
    fn would_refuse(&self, link: usize, rx: &[Addr], _bytes: &[u8]) -> Vec<(Addr, TxRefusal)> {
        rx.iter()
            .filter_map(|a| {
                if self.full.contains(&self.at[&(link, *a)]) {
                    Some((*a, TxRefusal::Full))
                } else if self.too_large.contains(&(link, *a)) {
                    Some((*a, TxRefusal::TooLarge))
                } else {
                    None
                }
            })
            .collect()
    }
    fn is_stream(&self, link: usize) -> bool {
        link == QUIC.0
    }
    fn in_flight_to(&self, peer: NodeId) -> BTreeSet<MsgKey> {
        self.queued
            .iter()
            .filter(|q| self.at.get(&(q.link, q.addr)) == Some(&peer))
            .filter_map(|q| NetMessage::decode(&q.bytes, &Modelled).ok())
            .map(|m| mesh_core::msg_key(&Modelled, None, &m))
            .collect()
    }
    fn schedule(&mut self, _at: Time, _timer: Timer) {}
    fn deliver(&mut self, _: MsgId, _: NodeId, _: Dest, _: Vec<u8>, _: Time) {}
    fn revocation_applied(&mut self, _subject: NodeId, _version: u32) {}
    fn origination(&self) -> Option<[u8; 32]> {
        None
    }
    fn crypto(&self) -> &dyn Crypto {
        &Modelled
    }
    fn signer(&self) -> &dyn Signer {
        &self.key
    }
}

/// The neighbor reachable over two links: QUIC (link 0, cost 10) and LoRa
/// (link 1, cost 400).
const QUIC: Path = (0, 1);
const LORA: Path = (1, 7);

fn peer() -> NodeId {
    NodeId::from_name("peer")
}

/// Another neighbor, on the LoRa link only.
const OTHER: Path = (1, 8);

fn other() -> NodeId {
    NodeId::from_name("other")
}

fn tag() -> GroupTag {
    GroupTag([7; 16])
}

/// A relay rooting `tag`'s tree with `peer` and `other` as branches, both
/// paths to `peer` up.
fn relay(cfg: Config) -> (NetNode, TestEnv) {
    let me = NodeId::from_name("relay");
    let mut n = NetNode::new("relay".into(), me);
    let mut env = TestEnv::new(cfg);
    let far = env.now + 3600 * SEC;
    n.trees.insert(
        tag(),
        Tree {
            roots: vec![me],
            local: false,
            down: BTreeMap::from([(peer(), far), (other(), far)]),
            joined_at: None,
            up: None,
            caps: BTreeMap::new(),
        },
    );
    env.at.insert(QUIC, peer());
    env.at.insert(LORA, peer());
    env.at.insert(OTHER, other());
    env.up(&mut n, peer(), LORA, 400);
    env.up(&mut n, peer(), QUIC, 10);
    env.up(&mut n, other(), OTHER, 400);
    env.metrics = Metrics::default();
    n.record_changes();
    (n, env)
}

fn cfg() -> Config {
    Config::default()
}

/// Group data from `src` (a third node), as it arrives from upstream.
fn data(n: u8) -> (MsgId, Vec<u8>) {
    let src = NodeId::from_name("src");
    let id = msg_id(src, u64::from(n));
    let m = NetMessage {
        id,
        kind: Kind::Data,
        src,
        dest: Dest::Group(tag()),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 3600,
        priority: 0,
        cap: None,
        cap_ref: None,
        payload: vec![n; 50],
        auth: None,
    };
    let mut m = m;
    m.sign(&ModelledKey(src));
    (id, m.encode().unwrap())
}

/// The upstream neighbor the data comes from (a third path).
fn upstream() -> NodeId {
    NodeId::from_name("up")
}

#[test]
fn a_neighbor_on_two_links_gets_one_copy_over_the_cheaper_one() {
    let (mut n, mut env) = relay(cfg());
    assert_eq!(n.path_to(peer()), Some(QUIC));
    let (id, bytes) = data(1);
    let o = n.deliver_net(&mut env, upstream(), &bytes).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    assert_eq!(env.data_on(QUIC), [id]);
    assert!(env.data_on(LORA).is_empty(), "no duplicate over LoRa");
    assert_eq!(env.data_on(OTHER), [id]);
}

#[test]
fn never_back_to_the_neighbor_it_came_from_over_any_link() {
    let (mut n, mut env) = relay(cfg());
    let (id, bytes) = data(1);
    // From the neighbor over LoRa: not sent back to it over QUIC.
    n.deliver_net(&mut env, peer(), &bytes).unwrap();
    assert!(env.data_on(QUIC).is_empty());
    assert!(env.data_on(LORA).is_empty());
    assert_eq!(env.data_on(OTHER), [id]);
}

#[test]
fn losing_the_cheap_link_moves_the_queue_and_keeps_the_branch() {
    let (mut n, mut env) = relay(cfg());
    let ids: Vec<MsgId> = (1..=3)
        .map(|i| {
            let (id, b) = data(i);
            n.deliver_net(&mut env, upstream(), &b).unwrap();
            id
        })
        .collect();
    assert_eq!(env.queued_for(peer()), ids);
    assert_eq!(env.path_now(&n, peer()), Some(QUIC));
    let asked = env.sent.len();
    // QUIC goes down: the neighbor is still reachable over LoRa.
    env.down(&mut n, peer(), QUIC);
    assert!(n.reachable(peer()));
    assert_eq!(n.path_to(peer()), Some(LORA));
    // The queue is the neighbor's: the same entries, in order, and the
    // driver sends them over LoRa. The core asked for nothing again.
    assert_eq!(env.queued_for(peer()), ids);
    assert_eq!(env.path_now(&n, peer()), Some(LORA));
    assert_eq!(env.sent.len(), asked, "nothing offered a second time");
    assert_eq!(env.metrics.path_switches, 1);
    assert!(n.trees[&tag()].down.contains_key(&peer()), "branch kept");
    // QUIC comes back: cheaper, so what is queued goes over it again.
    env.up(&mut n, peer(), QUIC, 10);
    assert_eq!(env.path_now(&n, peer()), Some(QUIC));
    assert_eq!(env.sent.len(), asked);
    // Each message is queued exactly once, a new one behind the others.
    let (id4, b4) = data(4);
    n.deliver_net(&mut env, upstream(), &b4).unwrap();
    assert_eq!(env.queued_for(peer()), [&ids[..], &[id4]].concat());
}

#[test]
fn a_neighbor_with_no_live_path_keeps_its_queue() {
    let (mut n, mut env) = relay(cfg());
    let (id, b) = data(1);
    n.deliver_net(&mut env, upstream(), &b).unwrap();
    env.down(&mut n, peer(), LORA);
    env.down(&mut n, peer(), QUIC);
    assert!(!n.reachable(peer()));
    // Both down: nothing goes out, and what is queued stays queued. New
    // transmissions still name the cheapest known path.
    assert_eq!(n.path_to(peer()), Some(QUIC));
    assert_eq!(env.path_now(&n, peer()), None);
    assert_eq!(env.queued_for(peer()), [id]);
    // LoRa comes back first: the queue goes out over it.
    env.up(&mut n, peer(), LORA, 400);
    assert_eq!(env.path_now(&n, peer()), Some(LORA));
    assert_eq!(env.queued_for(peer()), [id]);
}

#[test]
fn a_join_carries_a_reference_under_the_same_rule_as_data() {
    let admin = NodeId::from_name("admin");
    let (me, root) = (NodeId::from_name("member"), NodeId::from_name("root"));
    let cap = Capability::issue(admin, 1, me, Right::Subscribe);
    let group = cap.tag();
    let policy = || Config {
        caps: CapPolicy::CachedRef,
        ..cfg()
    };
    let mut n = NetNode::new("member".into(), me);
    let mut env = TestEnv::new(policy());
    env.key = ModelledKey(me);
    env.at.insert(QUIC, peer());
    env.at.insert(LORA, peer());
    env.up(&mut n, peer(), LORA, 400);
    env.up(&mut n, peer(), QUIC, 10);
    n.routes.insert(root, peer());
    n.subscribe(&mut env, group, vec![root], Some(cap.clone()))
        .unwrap();
    let last = |env: &TestEnv| {
        let q = env.queued.last().unwrap();
        let m = NetMessage::decode(&q.bytes, &Modelled).unwrap();
        assert_eq!(m.kind, Kind::Subscribe);
        ((q.link, q.addr), m, q.bytes.clone())
    };
    // Not yet acknowledged: the full capability.
    let (path, m, full) = last(&env);
    assert_eq!((path, m.cap.as_ref()), (QUIC, Some(&cap)));
    // Accepted in full: the refresh over QUIC carries its reference.
    n.hop_accepted(&Modelled, peer(), &full);
    env.queued.clear();
    n.send_join(&mut env, group, Class::Control).unwrap();
    let (path, m, by_ref) = last(&env);
    assert_eq!(path, QUIC);
    assert!(m.cap.is_none() && m.cap_ref == Some(cap.reference()));
    // Over LoRa, a datagram link, the same: the acknowledgement is the
    // neighbor's.
    env.down(&mut n, peer(), QUIC);
    env.queued.clear();
    n.send_join(&mut env, group, Class::Control).unwrap();
    let (path, m, _) = last(&env);
    assert_eq!(path, LORA);
    assert!(m.cap.is_none() && m.cap_ref == Some(cap.reference()));
    // The upstream: a reference it doesn't hold is refused (the sender
    // resends in full); after the full join is accepted, the capability
    // is cached and a reference is enough.
    let mut up = NetNode::new("root".into(), root);
    let mut up_env = TestEnv::new(policy());
    up_env.key = ModelledKey(root);
    let o = up.deliver_net(&mut up_env, me, &by_ref).unwrap();
    assert_eq!(
        o,
        IngressOutcome::Rejected(mesh_core::Refusal::UnknownCapRef)
    );
    let o = up.deliver_net(&mut up_env, me, &full).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    assert_eq!(up.verified.get(&cap.reference()), Some(&cap));
    let o = up.deliver_net(&mut up_env, me, &by_ref).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    assert_eq!(up.trees[&group].caps[&me].cap, cap);
}

/// Group data from `src` under `cap`, as it arrives from upstream.
fn capped(cap: &Capability, src: NodeId, i: u8) -> Vec<u8> {
    let mut m = NetMessage {
        id: msg_id(src, u64::from(i)),
        kind: Kind::Data,
        src,
        dest: Dest::Group(cap.tag()),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 3600,
        priority: 0,
        cap: Some(cap.clone()),
        cap_ref: None,
        payload: vec![i; 20],
        auth: None,
    };
    m.sign(&ModelledKey(src));
    m.encode().unwrap()
}

/// A relay under CachedRef with `peer` and `other` below it in the group
/// of `src`'s publish capability.
fn capped_relay() -> (NetNode, TestEnv, Capability, NodeId) {
    let (mut n, env) = relay(Config {
        caps: CapPolicy::CachedRef,
        ..cfg()
    });
    let src = NodeId::from_name("src");
    let cap = Capability::issue(NodeId::from_name("admin"), 1, src, Right::Publish);
    let t = n.trees.remove(&tag()).unwrap();
    n.trees.insert(cap.tag(), t);
    (n, env, cap, src)
}

/// What the relay queues for each path when message `i` arrives:
/// whether it carries the capability in full, and its bytes.
fn forwarded(
    n: &mut NetNode,
    env: &mut TestEnv,
    cap: &Capability,
    src: NodeId,
    i: u8,
) -> BTreeMap<Path, (bool, Vec<u8>)> {
    env.queued.clear();
    n.deliver_net(env, upstream(), &capped(cap, src, i))
        .unwrap();
    env.queued
        .iter()
        .map(|q| {
            let m = NetMessage::decode(&q.bytes, &Modelled).unwrap();
            assert_eq!(m.cap.is_some(), m.cap_ref.is_none());
            assert!(m.cap.is_none() || m.cap.as_ref() == Some(cap));
            assert!(m.cap_ref.is_none() || m.cap_ref == Some(cap.reference()));
            ((q.link, q.addr), (m.cap.is_some(), q.bytes.clone()))
        })
        .collect()
}

#[test]
fn a_reference_goes_on_any_link_once_the_neighbor_acknowledged() {
    let (mut n, mut env, cap, src) = capped_relay();
    // Only the neighbor on both links.
    n.trees.get_mut(&cap.tag()).unwrap().down.remove(&other());
    let f = forwarded(&mut n, &mut env, &cap, src, 1);
    let (full, over_quic) = f[&QUIC].clone();
    assert!(full, "not yet acknowledged");
    // Queued is not acknowledged: the next message still carries it.
    assert!(forwarded(&mut n, &mut env, &cap, src, 2)[&QUIC].0);
    // Accepted with the full capability: a reference is enough.
    n.hop_accepted(&Modelled, peer(), &over_quic);
    assert!(!forwarded(&mut n, &mut env, &cap, src, 3)[&QUIC].0);
    // Over LoRa (QUIC down), a datagram link, the same: the
    // acknowledgement is the neighbor's, whichever link carried it.
    env.down(&mut n, peer(), QUIC);
    assert!(!forwarded(&mut n, &mut env, &cap, src, 4)[&LORA].0);
}

#[test]
fn a_datagram_link_carries_the_capability_until_it_is_acknowledged() {
    let (mut n, mut env, cap, src) = capped_relay();
    n.trees.get_mut(&cap.tag()).unwrap().down.remove(&other());
    env.down(&mut n, peer(), QUIC);
    let (full, first) = forwarded(&mut n, &mut env, &cap, src, 1)[&LORA].clone();
    assert!(full, "not yet acknowledged");
    assert!(forwarded(&mut n, &mut env, &cap, src, 2)[&LORA].0);
    n.hop_accepted(&Modelled, peer(), &first);
    let (full, by_ref) = forwarded(&mut n, &mut env, &cap, src, 3)[&LORA].clone();
    assert!(!full, "acknowledged over the datagram link");
    // 114 B saved on cap -> cap_ref (122 - 8) plus 32 B omitted auth.public
    // plus 16 B omitted dest (total 162 B smaller than full in net v5).
    assert_eq!(first.len() - by_ref.len(), 162);
    // An accepted reference acknowledges nothing new and changes nothing.
    n.hop_accepted(&Modelled, peer(), &by_ref);
    assert!(!forwarded(&mut n, &mut env, &cap, src, 4)[&LORA].0);
    // The neighbor restarted (a new boot epoch): its cache is durable, so
    // it still gets the reference.
    n.neighbor_restarted(&mut env, peer()).unwrap();
    let (full, by_ref) = forwarded(&mut n, &mut env, &cap, src, 5)[&LORA].clone();
    assert!(!full, "kept across the neighbor's restart");
    // It lost the capability after all and refuses the reference: that
    // message goes again in full, and so does the next, until one in
    // full is accepted. Then references again.
    let resent = n
        .ref_rejected(&Modelled, peer(), &by_ref)
        .expect("repaired");
    let m = NetMessage::decode(&resent, &Modelled).unwrap();
    assert!(m.cap == Some(cap.clone()) && m.cap_ref.is_none());
    assert_eq!(m.id, msg_id(src, 5));
    assert!(
        n.ref_rejected(&Modelled, peer(), &resent).is_none(),
        "one resend"
    );
    assert!(forwarded(&mut n, &mut env, &cap, src, 6)[&LORA].0);
    n.hop_accepted(&Modelled, peer(), &resent);
    assert!(!forwarded(&mut n, &mut env, &cap, src, 7)[&LORA].0);
}

#[test]
fn a_transfer_to_several_receivers_is_by_reference_only_if_all_acknowledged() {
    let (mut n, mut env, cap, src) = capped_relay();
    env.down(&mut n, peer(), QUIC);
    // Both below on the LoRa link: one encoding for the two.
    let f = forwarded(&mut n, &mut env, &cap, src, 1);
    assert!(f[&LORA].0 && f[&OTHER].0);
    assert_eq!(f[&LORA].1, f[&OTHER].1);
    // Only one acknowledged: in full for both.
    n.hop_accepted(&Modelled, peer(), &f[&LORA].1);
    let f = forwarded(&mut n, &mut env, &cap, src, 2);
    assert!(f[&LORA].0 && f[&OTHER].0);
    assert_eq!(f[&LORA].1, f[&OTHER].1);
    // Both acknowledged: by reference for both.
    n.hop_accepted(&Modelled, other(), &f[&OTHER].1);
    let f = forwarded(&mut n, &mut env, &cap, src, 3);
    assert!(!f[&LORA].0 && !f[&OTHER].0);
    assert_eq!(f[&LORA].1, f[&OTHER].1);
    // One refuses the reference: in full for both until it accepts.
    assert!(n.ref_rejected(&Modelled, other(), &f[&OTHER].1).is_some());
    let f = forwarded(&mut n, &mut env, &cap, src, 4);
    assert!(f[&LORA].0 && f[&OTHER].0);
    n.hop_accepted(&Modelled, other(), &f[&OTHER].1);
    let f = forwarded(&mut n, &mut env, &cap, src, 5);
    assert!(!f[&LORA].0 && !f[&OTHER].0);
}

#[test]
fn too_large_for_one_link_goes_over_the_next() {
    let (mut n, mut env) = relay(cfg());
    env.too_large.insert(QUIC);
    let (id, b) = data(1);
    assert_eq!(
        n.deliver_net(&mut env, upstream(), &b).unwrap(),
        IngressOutcome::Accepted
    );
    assert_eq!(env.data_on(LORA), [id]);
    assert_eq!(env.metrics.branch_failed_too_large, 0);
    // And the driver sends it over that link, not the cheaper one.
    assert_eq!(env.path_now(&n, peer()), Some(LORA));
}

#[test]
fn unicast_split_horizon_is_by_neighbor() {
    let (mut n, mut env) = relay(cfg());
    let dest = NodeId::from_name("dest");
    // The route to `dest` goes through the neighbor.
    n.routes.insert(dest, peer());
    let mut m = NetMessage {
        id: msg_id(NodeId::from_name("src"), 9),
        kind: Kind::Data,
        src: NodeId::from_name("src"),
        dest: Dest::Node(dest),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 600,
        priority: 0,
        cap: None,
        cap_ref: None,
        payload: vec![1; 10],
        auth: None,
    };
    m.sign(&ModelledKey(m.src));
    let m = m.encode().unwrap();
    // Arriving from that neighbor over LoRa, it would go back to it over
    // QUIC (another link): deferred, the sender keeps it.
    let o = n.deliver_net(&mut env, peer(), &m).unwrap();
    assert_eq!(o, IngressOutcome::Deferred(Defer::NoRoute));
    assert_eq!(env.metrics.split_horizon, 1);
    assert!(env.sent.is_empty());
    // From anyone else it goes out over the neighbor's cheaper path.
    let o = n.deliver_net(&mut env, other(), &m).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    assert_eq!(env.sent.len(), 1);
    assert_eq!((env.sent[0].link, env.sent[0].addr), QUIC);
}

/// A path change whose step is rolled back puts back exactly the rows it
/// changed. The driver's queue needs nothing after it: it names no link.
#[test]
fn a_path_change_rolls_back_with_its_step() {
    let (mut n, mut env) = relay(cfg());
    let mut rows = n.rows();
    let (first, b) = data(1);
    n.deliver_net(&mut env, upstream(), &b).unwrap();
    // The neighbor's queue fills: its branch misses the next message.
    env.full.insert(peer());
    let (_, b) = data(2);
    n.deliver_net(&mut env, upstream(), &b).unwrap();
    for c in n.take_changes() {
        rows.apply(c);
    }
    assert_eq!(rows, n.rows());
    let queued = env.queued.clone();
    // Room again; the path change replays what the branch missed (its
    // catch-up cursor goes).
    env.full.clear();
    env.down(&mut n, peer(), QUIC);
    assert!(!n.touched().is_empty(), "the path change changed rows");
    assert_eq!(env.queued_for(peer()).len(), 2);
    // The step is rolled back: rows and the driver's queue go back.
    let before = n.touched().iter().map(|k| rows.get(k)).collect();
    n.revert(before).unwrap();
    env.queued = queued;
    assert_eq!(n.rows(), rows);
    // The path table is the driver's and stays; what is queued goes over
    // the path as it is now, with no step to move it.
    assert_eq!(env.queued_for(peer()), [first]);
    assert_eq!(env.path_now(&n, peer()), Some(LORA));
}

/// A member's join to its upstream, queued when the path to that upstream
/// changes, is not sent again or regenerated; a prune that follows (the
/// tree moved to another neighbor) is queued behind it, so the upstream
/// gets them in the order they were decided, over whichever link.
#[test]
fn a_join_then_a_prune_stay_in_order_across_a_path_change() {
    let me = NodeId::from_name("member");
    let root = NodeId::from_name("root");
    let mut n = NetNode::new("member".into(), me);
    let mut env = TestEnv::new(cfg());
    env.at.insert(QUIC, peer());
    env.at.insert(LORA, peer());
    env.at.insert(OTHER, other());
    env.up(&mut n, peer(), LORA, 400);
    env.up(&mut n, peer(), QUIC, 10);
    env.up(&mut n, other(), OTHER, 400);
    n.routes.insert(root, peer());
    let cap = Capability::issue(NodeId::from_name("admin"), 1, me, Right::Subscribe);
    n.subscribe(&mut env, tag(), vec![root], Some(cap)).unwrap();
    let kinds = |env: &TestEnv| -> Vec<(Kind, MsgId)> {
        env.queued
            .iter()
            .filter(|q| env.at[&(q.link, q.addr)] == peer())
            .map(|q| NetMessage::decode(&q.bytes, &Modelled).unwrap())
            .map(|m| (m.kind, m.id))
            .collect()
    };
    let queued = kinds(&env);
    assert!(matches!(queued[..], [(Kind::Subscribe, _)]));
    let join = queued[0].1;
    // The path to the upstream changes while the join is queued.
    env.down(&mut n, peer(), QUIC);
    assert_eq!(kinds(&env), [(Kind::Subscribe, join)], "the same join");
    assert_eq!(env.path_now(&n, peer()), Some(LORA));
    // The tree moves to another neighbor: the old upstream is pruned,
    // after the join it was sent.
    n.routes.insert(root, other());
    n.routes_changed(&mut env).unwrap();
    let queued = kinds(&env);
    assert_eq!(queued.len(), 2, "{queued:?}");
    assert_eq!(queued[0], (Kind::Subscribe, join));
    assert_eq!(queued[1].0, Kind::Prune);
    // And back to QUIC: still those two, in that order.
    env.up(&mut n, peer(), QUIC, 10);
    assert_eq!(kinds(&env), queued);
    assert_eq!(env.path_now(&n, peer()), Some(QUIC));
}
