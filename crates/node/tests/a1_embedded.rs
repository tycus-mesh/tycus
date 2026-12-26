//! A1: a node embedded in this process (`daemon::spawn`), reached over an
//! in-process socket pair (spec/app.md §7). One test per binary: the node
//! clock starts once per process.

#[path = "common/cli.rs"]
mod cli;

use std::time::Duration;

use cli::Net;
use mesh_core::NodeId;
use node::config::{NodeConfig, unhex16};
use node::daemon::{self, Paths};

#[test]
fn embedded_node_enrolls_and_receives_without_a_socket() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("bob", false);
    n.start("alice");
    let dir = n.nodes["bob"].dir.clone();
    let cfg = NodeConfig::load(&dir.join("node.conf")).unwrap();
    let bob = daemon::spawn(cfg.clone(), Paths { data: dir.clone() }).unwrap();
    assert!(
        !dir.join("app.sock").exists(),
        "an embedded node binds no socket"
    );
    assert!(
        daemon::spawn(cfg, Paths { data: dir.clone() }).is_err(),
        "one node per process"
    );

    let token = n.cli(&["invite", &n.dir("alice")]).line();
    let mut c = bob.connect("chat").unwrap();
    c.enroll(&token).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !c.peers().unwrap().iter().any(|p| p.up) {
        assert!(std::time::Instant::now() < deadline, "alice never came up");
        std::thread::sleep(Duration::from_millis(100));
    }

    // A unicast from alice reaches bob's application through the pair.
    let bob_id = NodeId(unhex16(&n.id("bob")).unwrap());
    let payload = vec![0x20, 1, 2, 3];
    n.client("alice")
        .send_to(bob_id, payload.clone(), None)
        .unwrap();
    let d = c.next(Duration::from_secs(10)).unwrap().expect("delivered");
    assert_eq!(d.payload, payload);
    c.ack(d.src, d.msg_id).unwrap();

    // A second connection is another application's view of the same node.
    let mut other = bob.connect("other").unwrap();
    assert!(other.next(Duration::ZERO).unwrap().is_none());

    // After shutdown, new connections fail fast with "node stopped".
    bob.shutdown().unwrap();
    let err = bob
        .connect("after-stop")
        .err()
        .expect("must fail after stop");
    assert!(err.to_string().contains("node stopped"), "{err:#}");
}
