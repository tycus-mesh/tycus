//! E7: network revocation between real daemons (spec/net.md, Network
//! revocation; Connection): the origination node revokes a node, the
//! record spreads, links to the revoked node close and stay refused, a
//! neighbor that was away gets the record from the digests at link-up, and
//! the record survives a restart.

mod common;

use std::time::{Duration, Instant};

use common::{Cluster, status};
use mesh_core::NodeId;

/// `o` is the origination node; `a` dials it, and `x` and `b` dial `a`.
fn star() -> Cluster {
    Cluster::new(
        common::NODE_BIN,
        &["o", "a", "x", "b"],
        &[("o", "a"), ("a", "x"), ("a", "b")],
        "cachedref",
    )
}

/// Wait until `f` holds, or fail with `what`.
fn wait(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn holds(c: &Cluster, on: &str, id: NodeId) -> bool {
    status(c, on).net_revoked.contains(&id)
}

fn link_up(c: &Cluster, on: &str, peer: &str) -> bool {
    status(c, on).is_up(&c.link_name(on, peer))
}

#[test]
fn a_revoked_node_loses_its_links_and_every_node_learns_it() {
    let mut c = star();
    c.start_all();
    c.wait_links(Duration::from_secs(20));
    let x = c.nodes[c.idx("x")].id;
    // Only the origination node revokes.
    assert!(c.client("a").revoke_node(x).is_err());

    // b is away when x is revoked.
    c.kill("b");
    c.client("o").revoke_node(x).unwrap();
    let t = Duration::from_secs(20);
    wait("a holds the record", t, || holds(&c, "a", x));
    wait("a closes its link to x", t, || !link_up(&c, "a", "x"));
    // x keeps dialing, and is refused at the credential exchange.
    std::thread::sleep(Duration::from_secs(3));
    assert!(!link_up(&c, "a", "x"), "x got its link back");

    // b comes back: the digests differ, and a sends it the record.
    c.start("b");
    wait("b holds the record", t, || holds(&c, "b", x));
    assert_eq!(status(&c, "o").net_revoked, [x]);

    // Permanent: after a restart a still holds it, and still refuses x.
    c.kill("a");
    c.start("a");
    wait("a's link to o", t, || link_up(&c, "a", "o"));
    assert!(holds(&c, "a", x));
    std::thread::sleep(Duration::from_secs(3));
    assert!(!link_up(&c, "a", "x"), "x got a link after a's restart");
}
