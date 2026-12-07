//! E6: `node reset-state` keeps a node in its groups. After a reset (what
//! an operator runs when the state schema changed) each side's custody and
//! routing state is gone, but its enrollment and membership stay: the
//! conversation goes on both ways without anyone joining again.

#[path = "common/cli.rs"]
mod cli;

use cli::Net;

/// Stop `who`, reset its state, start it again and wait for its link.
fn reset(n: &mut Net, who: &str, peer: &str) {
    n.kill(who);
    let o = n.cli(&["reset-state", &n.dir(who)]);
    assert!(o.ok, "reset-state failed: {}", o.stderr);
    assert!(o.stdout.contains("membership kept"), "{}", o.stdout);
    n.start(who);
    n.wait_up(who, peer);
}

/// `from` sends `text`; `to` gets it (its history reaches `len` lines).
fn exchange(n: &Net, from: &str, to: &str, tag: &str, text: &str, len: usize) {
    n.send(&n.dir(from), tag, text).line();
    n.sync_until(to, text, |n| n.history(to, tag).len() == len);
    assert_eq!(n.history(to, tag).last().unwrap().1, text);
}

#[test]
fn a_reset_node_stays_in_its_conversation() {
    let mut n = Net::new();
    let tag = n.pair();
    exchange(&n, "alice", "bob", &tag, "before", 1);

    // The member: its subscription and publish right come back.
    reset(&mut n, "bob", "alice");
    exchange(&n, "alice", "bob", &tag, "to a reset bob", 2);
    exchange(&n, "bob", "alice", &tag, "from a reset bob", 3);

    // The admin, root of the group's tree.
    reset(&mut n, "alice", "bob");
    exchange(&n, "alice", "bob", &tag, "from a reset alice", 4);
    exchange(&n, "bob", "alice", &tag, "to a reset alice", 5);
}
