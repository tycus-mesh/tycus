//! R7: a hostile but authenticated neighbor and tree maintenance.
//! mallory (played by the test) is a configured peer of ra and rb.

mod common;

use std::time::Duration;

use common::{Cluster, Mallory, expect, join_payload, message, status};
use identity::NodeKey;
use mesh_core::msg::{Capability, Dest, Kind, Right};
use mesh_core::{Defer, Refusal, msg_id};
use node::crypto::KeySigner;
use node::hop::HopReply;

fn cluster() -> Cluster {
    cluster_with("max_trees 32\nmax_branches 8\n")
}

fn cluster_with(limits: &str) -> Cluster {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob", "carol", "mallory"],
        &[
            ("alice", "ra"),
            ("ra", "rb"),
            ("rb", "bob"),
            ("rb", "carol"),
            ("ra", "mallory"),
            ("rb", "mallory"),
        ],
        "cachedref",
        limits,
    );
    for n in ["alice", "ra", "rb", "bob", "carol"] {
        c.start(n);
    }
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    for m in ["alice", "bob", "carol"] {
        c.client(m)
            .subscribe(
                tag,
                roots.clone(),
                Some(c.cap(m, Right::Subscribe, 1)),
                vec![],
            )
            .unwrap();
    }
    c.client("alice")
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    c
}

fn rejected(r: &HopReply, why: Refusal) -> bool {
    r.refusal() == Some(why)
}

#[test]
fn a_router_join_needs_a_valid_capability_and_nobody_prunes_another_branch() {
    let c = cluster();
    let mut mallory = Mallory::new(&c, "mallory");
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    let (me, carol) = (mallory.id, c.nodes[c.idx("carol")].id);
    let exp = mesh_core::node::HOP_LOCAL_LIFETIME_S;
    // Every message is signed: carol's prune is one carol signed, which
    // mallory passes on.
    let carol_key = NodeKey::load_or_create(&c.nodes[c.idx("carol")].dir.join("node.key")).unwrap();
    let ctl = |kind, src, hops, n, cap| {
        message(
            if src == carol {
                &carol_key
            } else {
                &mallory.key
            },
            true,
            kind,
            src,
            Dest::Group(tag),
            msg_id(src, n),
            cap,
            join_payload(&roots),
            hops,
            exp,
        )
    };
    // Carol's capability as mallory issued it: not the group admin's.
    let forged = Capability::issue_with(&KeySigner(&mallory.key), 1, carol, Right::Subscribe, 1);
    let replies = mallory.send(
        &c,
        "rb",
        &[
            // A router join with a capability the admin didn't sign.
            ctl(Kind::Subscribe, me, 0, 1, Some(forged)),
            // A router join with carol's real one: any member below.
            ctl(
                Kind::Subscribe,
                me,
                0,
                2,
                Some(c.cap("carol", Right::Subscribe, 1)),
            ),
            // A prune in carol's name.
            ctl(Kind::Prune, carol, 1, 3, None),
            // Our own prune: accepted, and it can only touch our branch.
            ctl(Kind::Prune, me, 1, 4, None),
        ],
    );
    assert!(
        rejected(&replies[0], Refusal::Unauthorized),
        "router join with a forged capability: {:?}",
        replies[0]
    );
    assert!(
        matches!(replies[1], HopReply::Accepted { .. }),
        "router join with a member's capability: {:?}",
        replies[1]
    );
    assert!(
        rejected(&replies[2], Refusal::Unauthorized),
        "prune as carol: {:?}",
        replies[2]
    );
    assert!(
        matches!(replies[3], HopReply::Accepted { .. }),
        "own prune: {:?}",
        replies[3]
    );
    c.client("alice")
        .send(tag, b"still flowing".to_vec())
        .unwrap();
    for n in ["bob", "carol"] {
        expect(&c, n, &[b"still flowing"], Duration::from_secs(20));
    }
}

/// A member join from mallory to group `i` of her own (she is its admin),
/// with her own valid capability.
fn own_group_join(
    mallory: &Mallory,
    roots: &[mesh_core::NodeId],
    i: u32,
) -> mesh_core::msg::NetMessage {
    let me = mallory.id;
    let cap = Capability::issue_with(&KeySigner(&mallory.key), i, me, Right::Subscribe, 1);
    message(
        &mallory.key,
        true,
        Kind::Subscribe,
        me,
        Dest::Group(cap.tag()),
        msg_id(me, u64::from(i) + 1),
        Some(cap),
        join_payload(roots),
        0,
        60,
    )
}

fn flood(c: &Cluster, mallory: &mut Mallory, n: u32) -> Vec<HopReply> {
    let roots = vec![c.nodes[c.idx("ra")].id];
    let joins: Vec<_> = (0..n).map(|i| own_group_join(mallory, &roots, i)).collect();
    mallory.send(c, "ra", &joins)
}

#[test]
fn tree_count_is_bounded() {
    // The per-neighbor bound is above the node-wide one here.
    let c = cluster_with("max_trees 16\nmax_branches 64\n");
    let mut mallory = Mallory::new(&c, "mallory");
    let before = status(&c, "ra").trees;
    let replies = flood(&c, &mut mallory, 100);
    let accepted = replies
        .iter()
        .filter(|r| matches!(r, HopReply::Accepted { .. }))
        .count();
    assert_eq!(accepted, 16 - before, "max_trees");
    assert_eq!(status(&c, "ra").trees, 16);
    let tag = c.tag();
    c.client("alice").send(tag, b"real group".to_vec()).unwrap();
    expect(&c, "bob", &[b"real group"], Duration::from_secs(20));
}

#[test]
fn join_flood_is_bounded_and_harmless() {
    // The tree-state limits, not the ingress control budget (R10), are
    // under test here: lift the budget.
    let c = cluster_with("max_trees 32\nmax_branches 8\ncontrol_per_min 100000\n");
    let mut mallory = Mallory::new(&c, "mallory");
    let roots = vec![c.nodes[c.idx("ra")].id];
    let joins: Vec<_> = (0..400u32)
        .map(|i| own_group_join(&mallory, &roots, i))
        .collect();
    let before = status(&c, "ra");
    let replies = mallory.send(&c, "ra", &joins);
    let accepted = replies
        .iter()
        .filter(|r| matches!(r, HopReply::Accepted { .. }))
        .count();
    // Capacity is retryable, not a verdict on the joins.
    let limited = replies
        .iter()
        .filter(|r| r.defer() == Some(Defer::StateFull))
        .count();
    assert_eq!(accepted, 8, "max_branches per neighbor");
    assert_eq!(limited, 400 - 8);
    let after = status(&c, "ra");
    assert!(after.trees <= 32, "trees bounded: {}", after.trees);
    assert_eq!(after.trees, before.trees + 8);
    // Joining creates no traffic of its own beyond tree upkeep: the root
    // has nowhere to send them, and the real group is unaffected.
    let tag = c.tag();
    c.client("alice")
        .send(tag, b"after the flood".to_vec())
        .unwrap();
    for n in ["bob", "carol"] {
        expect(&c, n, &[b"after the flood"], Duration::from_secs(20));
    }
}
