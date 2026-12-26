//! R22: home server push notification registration (`msg-push/1`),
//! non-blocking wake-up dispatch, `410 Gone` auto-cleanup,
//! revocation cleanup, and unregister.

#[path = "common/cli.rs"]
mod cli;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cli::Net;
use mesh_core::msg::{Capability, Right};
use mesh_core::{GroupTag, NodeId};
use node::config::{NodeConfig, unhex16};
use node::daemon::{self, Paths, PushDispatcher, PushOutcome};
use node::store::Store;

/// Serializes in-process `daemon::spawn_with_push_dispatcher` tests when
/// `cargo test` runs tests in the same process (because `node::clock` is
/// process-global).
static CLOCK_LOCK: Mutex<()> = Mutex::new(());

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn mailbox_join(tag: GroupTag, roots: &[NodeId], cap: &Capability) -> Vec<u8> {
    let mut p = vec![0x10];
    p.extend_from_slice(&tag.0);
    p.push(roots.len() as u8);
    for r in roots {
        p.extend_from_slice(&r.0);
    }
    p.extend_from_slice(&cap.encode());
    p
}

fn table_rows(client: &mut node::app::Client, table: &str) -> u64 {
    client
        .status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap()
        .get(table)
        .copied()
        .unwrap_or(0)
}

struct DispatchGate {
    url: String,
    started_tx: Option<tokio::sync::oneshot::Sender<()>>,
    release_rx: Option<tokio::sync::oneshot::Receiver<()>>,
}

#[derive(Default)]
struct MockState {
    calls: Vec<(String, String)>,
    outcomes: BTreeMap<String, PushOutcome>,
    default_outcome: Option<PushOutcome>,
    /// Optional barrier to pause an in-flight dispatch for testing stale-410 vs
    /// re-registration ordering.
    gate: Option<DispatchGate>,
}

#[derive(Clone, Default)]
struct MockDispatcher {
    state: Arc<Mutex<MockState>>,
}

impl MockDispatcher {
    fn calls(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().calls.clone()
    }

    fn set_outcome_for(&self, url: &str, outcome: PushOutcome) {
        self.state
            .lock()
            .unwrap()
            .outcomes
            .insert(url.to_owned(), outcome);
    }

    fn arm_gate(
        &self,
        url: &str,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        self.state.lock().unwrap().gate = Some(DispatchGate {
            url: url.to_owned(),
            started_tx: Some(started_tx),
            release_rx: Some(release_rx),
        });
        (started_rx, release_tx)
    }
}

impl PushDispatcher for MockDispatcher {
    fn dispatch(
        &self,
        url: String,
        auth_token: String,
    ) -> Pin<Box<dyn Future<Output = PushOutcome> + Send>> {
        let state = self.state.clone();
        Box::pin(async move {
            let (outcome, gate_rx) = {
                let mut g = state.lock().unwrap();
                g.calls.push((url.clone(), auth_token));
                let outcome = g
                    .outcomes
                    .get(&url)
                    .copied()
                    .or(g.default_outcome)
                    .unwrap_or(PushOutcome::Delivered);
                let gate_rx = if g.gate.as_ref().is_some_and(|gate| gate.url == url) {
                    let gate = g.gate.as_mut().unwrap();
                    if let Some(tx) = gate.started_tx.take() {
                        let _ = tx.send(());
                    }
                    gate.release_rx.take()
                } else {
                    None
                };
                (outcome, gate_rx)
            };
            if let Some(rx) = gate_rx {
                let _ = rx.await;
            }
            outcome
        })
    }
}

/// Set up a group administered by `alice`, served by `home` as mailbox, and
/// return its `GroupTag`.
fn setup_mailbox_group(
    n: &Net,
    home_client: &mut node::app::Client,
    home_id: NodeId,
    alice_id: NodeId,
    bob_id: NodeId,
) -> GroupTag {
    let mut alice = n.client("alice");
    let home_cap = alice.issue_cap(1, home_id, Right::Subscribe, 1).unwrap();
    let alice_sub = alice.issue_cap(1, alice_id, Right::Subscribe, 1).unwrap();
    let alice_pub = alice.issue_cap(1, alice_id, Right::Publish, 1).unwrap();
    let bob_sub = alice.issue_cap(1, bob_id, Right::Subscribe, 1).unwrap();
    let tag = alice_pub.tag();

    alice
        .subscribe(tag, vec![alice_id], Some(alice_sub), vec![home_id])
        .unwrap();
    alice.grant_publish(alice_pub).unwrap();
    n.client("bob")
        .subscribe(tag, vec![alice_id], Some(bob_sub), vec![home_id])
        .unwrap();

    alice
        .send_to(home_id, mailbox_join(tag, &[alice_id], &home_cap), None)
        .unwrap();
    wait_until("home serves group in mailbox_groups", || {
        table_rows(home_client, "mailbox_groups") == 1
    });
    tag
}

#[test]
fn push_group_per_message_online_offline_and_unregister() {
    let _guard = CLOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut n = Net::new();
    n.init("home", true);
    n.configure("home", "mailbox 8388608\n");
    n.init("alice", false);
    n.init("bob", false);

    let mock = Arc::new(MockDispatcher::default());
    let home_dir = n.nodes["home"].dir.clone();
    let home_cfg = NodeConfig::load(&home_dir.join("node.conf")).unwrap();
    let home = daemon::spawn_with_push_dispatcher(home_cfg, Paths { data: home_dir }, mock.clone())
        .unwrap();
    let mut home_client = home.connect("test").unwrap();

    n.start("alice");
    n.start("bob");

    let tok_a = home_client.invite(0, 600, None).unwrap();
    let tok_b = home_client.invite(0, 600, None).unwrap();
    n.client("alice").enroll(&tok_a).unwrap();
    n.client("bob").enroll(&tok_b).unwrap();

    wait_until("alice and bob up on home", || {
        let st = home_client.status().unwrap();
        st.is_up("alice") && st.is_up("bob")
    });
    n.wait_up("alice", "home");
    n.wait_up("bob", "home");

    let home_id = NodeId(unhex16(&n.id("home")).unwrap());
    let alice_id = NodeId(unhex16(&n.id("alice")).unwrap());
    let bob_id = NodeId(unhex16(&n.id("bob")).unwrap());
    let tag = setup_mailbox_group(&n, &mut home_client, home_id, alice_id, bob_id);

    let bob_url = "https://push.example.com/v1/push/bob-device";
    let bob_tok = "bob_token_0123456789abcdef";
    n.client("bob")
        .push_register(None, bob_url.into(), bob_tok.into(), vec![tag])
        .unwrap();

    // 1. Even while bob's link is up (e.g. background refresh wake or swipe-home
    //    race), a group message logged by the mailbox fires a push immediately;
    //    foreground presentation suppression is handled on the iOS client.
    n.client("alice").send(tag, b"online-msg".to_vec()).unwrap();
    wait_until("mailbox logged online-msg", || {
        table_rows(&mut home_client, "mailbox_log") == 1
    });
    wait_until("push dispatched for online-msg", || mock.calls().len() == 1);
    assert_eq!(mock.calls(), vec![(bob_url.to_owned(), bob_tok.to_owned())]);

    // 2. Bob disconnects (offline). Alice sends 3 sequential group messages
    //    well within 5 s: every message fires a push immediately (no 5 s drop window).
    n.kill("bob");
    wait_until("bob link down on home", || {
        !home_client.status().unwrap().is_up("bob")
    });
    for i in 0..3u8 {
        let expected_calls = usize::from(i) + 2;
        n.client("alice")
            .send(tag, format!("offline-burst-{i}").into_bytes())
            .unwrap();
        wait_until("push dispatched for offline message", || {
            mock.calls().len() == expected_calls
        });
    }
    wait_until("mailbox logged all 3 burst messages", || {
        table_rows(&mut home_client, "mailbox_log") == 4
    });
    assert_eq!(
        mock.calls(),
        vec![(bob_url.to_owned(), bob_tok.to_owned()); 4],
        "every incoming message must dispatch a push without a 5 s drop window"
    );

    // 3. Bob reconnects, unregisters, and goes offline again -> no further pushes fire.
    n.start("bob");
    n.wait_up("bob", "home");
    wait_until("bob back up on home", || {
        home_client.status().unwrap().is_up("bob")
    });
    n.client("bob").push_unregister(None).unwrap();
    n.kill("bob");
    wait_until("bob link down after unregister", || {
        !home_client.status().unwrap().is_up("bob")
    });

    n.client("alice")
        .send(tag, b"after-unregister".to_vec())
        .unwrap();
    wait_until("mailbox logged after-unregister", || {
        table_rows(&mut home_client, "mailbox_log") == 5
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        mock.calls().len(),
        4,
        "unregistered peer must not receive pushes"
    );

    drop(home_client);
    home.shutdown().unwrap();
}

#[test]
fn push_410_gone_deletes_registration_without_racing_reregistration() {
    let _guard = CLOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut n = Net::new();
    n.init("home", true);
    n.configure("home", "mailbox 8388608\n");
    n.init("alice", false);
    n.init("bob", false);

    let mock = Arc::new(MockDispatcher::default());
    let home_dir = n.nodes["home"].dir.clone();
    let home_cfg = NodeConfig::load(&home_dir.join("node.conf")).unwrap();
    let home = daemon::spawn_with_push_dispatcher(
        home_cfg,
        Paths {
            data: home_dir.clone(),
        },
        mock.clone(),
    )
    .unwrap();
    let mut home_client = home.connect("test").unwrap();

    n.start("alice");
    n.start("bob");
    let tok_a = home_client.invite(0, 600, None).unwrap();
    let tok_b = home_client.invite(0, 600, None).unwrap();
    n.client("alice").enroll(&tok_a).unwrap();
    n.client("bob").enroll(&tok_b).unwrap();
    wait_until("alice and bob up on home", || {
        let st = home_client.status().unwrap();
        st.is_up("alice") && st.is_up("bob")
    });
    n.wait_up("alice", "home");
    n.wait_up("bob", "home");

    let home_id = NodeId(unhex16(&n.id("home")).unwrap());
    let alice_id = NodeId(unhex16(&n.id("alice")).unwrap());
    let bob_id = NodeId(unhex16(&n.id("bob")).unwrap());
    let tag = setup_mailbox_group(&n, &mut home_client, home_id, alice_id, bob_id);

    let url1 = "https://push.example.com/v1/push/old-sub";
    let tok1 = "old_secret_token_0123456789";
    let url2 = "https://push.example.com/v1/push/new-sub";
    let tok2 = "new_secret_token_0123456789";

    mock.set_outcome_for(url1, PushOutcome::Gone);
    mock.set_outcome_for(url2, PushOutcome::Gone);
    let (mut started_rx, release_tx) = mock.arm_gate(url1);

    n.client("bob")
        .push_register(None, url1.into(), tok1.into(), vec![tag])
        .unwrap();
    n.kill("bob");
    wait_until("bob down", || !home_client.status().unwrap().is_up("bob"));

    // Trigger a push to url1, which pauses mid-flight before returning 410 Gone.
    n.client("alice")
        .send(tag, b"trigger-old".to_vec())
        .unwrap();
    wait_until("old push in flight", || started_rx.try_recv().is_ok());

    // While old push is in flight, bob comes back and re-registers with (url2, tok2).
    n.start("bob");
    n.wait_up("bob", "home");
    wait_until("bob up", || home_client.status().unwrap().is_up("bob"));
    n.client("bob")
        .push_register(None, url2.into(), tok2.into(), vec![tag])
        .unwrap();

    // Release the stale 410 Gone for url1; it MUST NOT delete url2!
    let _ = release_tx.send(());
    std::thread::sleep(Duration::from_millis(250));

    // Bob goes offline again; a new group message MUST still dispatch to (url2, tok2).
    n.kill("bob");
    wait_until("bob down again", || {
        !home_client.status().unwrap().is_up("bob")
    });
    n.client("alice")
        .send(tag, b"trigger-new".to_vec())
        .unwrap();
    wait_until("push dispatched to new url2", || mock.calls().len() == 2);
    assert_eq!(mock.calls()[1], (url2.to_owned(), tok2.to_owned()));

    // Now url2 returned 410 Gone matching the current registration -> deleted in SQLite.
    wait_until("push_endpoints row deleted after matching 410", || {
        table_rows(&mut home_client, "push_endpoints") == 0
    });
    assert_eq!(table_rows(&mut home_client, "push_tags"), 0);

    drop(home_client);
    home.shutdown().unwrap();

    let store = Store::open(&home_dir.join("node.db")).unwrap();
    assert!(store.push_endpoint(&bob_id).unwrap().is_none());
}

#[test]
fn push_revocation_deletes_registration() {
    let _guard = CLOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut n = Net::new();
    n.init("home", true);
    n.configure("home", "mailbox 8388608\n");
    n.init("alice", false);
    n.init("bob", false);

    let mock = Arc::new(MockDispatcher::default());
    let home_dir = n.nodes["home"].dir.clone();
    let home_cfg = NodeConfig::load(&home_dir.join("node.conf")).unwrap();
    let home = daemon::spawn_with_push_dispatcher(
        home_cfg,
        Paths {
            data: home_dir.clone(),
        },
        mock.clone(),
    )
    .unwrap();
    let mut home_client = home.connect("test").unwrap();

    n.start("alice");
    n.start("bob");
    let tok_a = home_client.invite(0, 600, None).unwrap();
    let tok_b = home_client.invite(0, 600, None).unwrap();
    n.client("alice").enroll(&tok_a).unwrap();
    n.client("bob").enroll(&tok_b).unwrap();
    wait_until("alice and bob up", || {
        let st = home_client.status().unwrap();
        st.is_up("alice") && st.is_up("bob")
    });
    n.wait_up("alice", "home");
    n.wait_up("bob", "home");

    let home_id = NodeId(unhex16(&n.id("home")).unwrap());
    let alice_id = NodeId(unhex16(&n.id("alice")).unwrap());
    let bob_id = NodeId(unhex16(&n.id("bob")).unwrap());
    let tag = setup_mailbox_group(&n, &mut home_client, home_id, alice_id, bob_id);

    n.client("bob")
        .push_register(
            None,
            "https://push.example.com/v1/push/bob-rev".into(),
            "rev_secret_token_0123456789".into(),
            vec![tag],
        )
        .unwrap();
    assert_eq!(table_rows(&mut home_client, "push_endpoints"), 1);

    // Revoke bob from the network -> push registration must be deleted immediately.
    home_client.revoke_node(bob_id).unwrap();
    wait_until("bob disconnected and push_endpoints cleared", || {
        !home_client.status().unwrap().is_up("bob")
            && table_rows(&mut home_client, "push_endpoints") == 0
    });
    assert_eq!(table_rows(&mut home_client, "push_tags"), 0);

    // Group messages after revocation must NOT push to bob.
    n.client("alice")
        .send(tag, b"post-revoke".to_vec())
        .unwrap();
    wait_until("mailbox logged post-revoke", || {
        table_rows(&mut home_client, "mailbox_log") == 1
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(mock.calls().is_empty());

    drop(home_client);
    home.shutdown().unwrap();

    let store = Store::open(&home_dir.join("node.db")).unwrap();
    assert!(store.push_endpoint(&bob_id).unwrap().is_none());
}

#[test]
fn push_disabled_without_mailbox_and_unicast_wakes_offline_node() {
    let _guard = CLOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut n = Net::new();
    n.init("home", true);
    n.init("bob", false);

    // Part A: without `mailbox`, msg-push/1 returns Disabled.
    let home_dir = n.nodes["home"].dir.clone();
    let home_cfg = NodeConfig::load(&home_dir.join("node.conf")).unwrap();
    let home = daemon::spawn(
        home_cfg,
        Paths {
            data: home_dir.clone(),
        },
    )
    .unwrap();
    let mut home_client = home.connect("test").unwrap();

    n.start("bob");
    let tok_b = home_client.invite(0, 600, None).unwrap();
    n.client("bob").enroll(&tok_b).unwrap();
    n.wait_up("bob", "home");
    wait_until("bob up", || home_client.status().unwrap().is_up("bob"));

    let err = n
        .client("bob")
        .push_register(
            None,
            "https://push.example.com/v1/push/bob-disabled".into(),
            "disabled_token_0123456789".into(),
            vec![],
        )
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("mailbox"),
        "expected Disabled error mentioning mailbox, got: {err:#}"
    );

    drop(home_client);
    home.shutdown().unwrap();

    // Part B: enable mailbox and verify unicast to offline bob triggers push even with 0 tags.
    n.configure("home", "mailbox 8388608\n");
    let mock = Arc::new(MockDispatcher::default());
    let home_cfg = NodeConfig::load(&home_dir.join("node.conf")).unwrap();
    let home = daemon::spawn_with_push_dispatcher(home_cfg, Paths { data: home_dir }, mock.clone())
        .unwrap();
    let mut home_client = home.connect("test").unwrap();
    wait_until("bob reconnected to home", || {
        home_client.status().unwrap().is_up("bob")
    });

    let url = "https://push.example.com/v1/push/bob-unicast";
    let tok = "unicast_token_0123456789abcd";
    n.client("bob")
        .push_register(None, url.into(), tok.into(), vec![])
        .unwrap();

    n.kill("bob");
    wait_until("bob offline", || {
        !home_client.status().unwrap().is_up("bob")
    });

    let bob_id = NodeId(unhex16(&n.id("bob")).unwrap());
    // Welcome-like unicast (first byte 0x02, outside mailbox 0x10..=0x1F) to offline bob.
    let _ = home_client.send_to(bob_id, vec![0x02, 0xaa, 0xbb, 0xcc], None);
    wait_until("unicast push dispatched", || !mock.calls().is_empty());
    assert_eq!(mock.calls(), vec![(url.to_owned(), tok.to_owned())]);

    drop(home_client);
    home.shutdown().unwrap();
}

#[test]
fn quic_suspend_closes_link_immediately_and_resumes_cleanly() {
    let _guard = CLOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut n = Net::new();
    n.init("home", true);
    n.configure("home", "mailbox 8388608\n");
    n.init("alice", false);
    n.init("bob", false);

    // Run home and alice as external processes so bob is the single embedded
    // in-process daemon (each process owns one node clock).
    n.start("home");
    n.start("alice");

    let bob_dir = n.nodes["bob"].dir.clone();
    let bob_cfg = NodeConfig::load(&bob_dir.join("node.conf")).unwrap();
    let bob = daemon::spawn(bob_cfg, Paths { data: bob_dir }).unwrap();
    let mut bob_client = bob.connect("test").unwrap();

    let mut home_client = n.client("home");
    let tok_a = home_client.invite(0, 600, None).unwrap();
    let tok_b = home_client.invite(0, 600, None).unwrap();
    n.client("alice").enroll(&tok_a).unwrap();
    bob_client.enroll(&tok_b).unwrap();

    wait_until("alice and bob up on home", || {
        let st = home_client.status().unwrap();
        st.is_up("alice") && st.is_up("bob")
    });
    n.wait_up("alice", "home");
    wait_until("bob sees home up", || {
        bob_client.status().unwrap().is_up("home")
    });

    // 1. Bob suspends QUIC (mobile background) -> home observes CONNECTION_CLOSE
    //    well under IDLE_TIMEOUT (8 s), and network_changed while suspended
    //    must NOT reconnect QUIC.
    let t_suspend = std::time::Instant::now();
    bob.set_quic_suspended(true).unwrap();
    wait_until("home observes bob down quickly after suspend", || {
        !home_client.status().unwrap().is_up("bob")
    });
    assert!(
        t_suspend.elapsed() < Duration::from_secs(3),
        "QUIC suspend must drop link via CONNECTION_CLOSE, not 8s IDLE_TIMEOUT (took {:?})",
        t_suspend.elapsed()
    );
    wait_until("bob observes home down", || {
        !bob_client.status().unwrap().is_up("home")
    });
    bob.network_changed().unwrap();
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        !home_client.status().unwrap().is_up("bob"),
        "network_changed must not reconnect QUIC while suspended"
    );

    // 2. Bob resumes QUIC -> rebinds ephemeral sockets and reconnects cleanly
    //    to home without needing a follow-up network_changed call or waiting
    //    out IDLE_TIMEOUT (8 s).
    let t_resume = std::time::Instant::now();
    bob.set_quic_suspended(false).unwrap();
    wait_until("home sees bob up again after resume", || {
        home_client.status().unwrap().is_up("bob")
    });
    assert!(
        t_resume.elapsed() < Duration::from_secs(3),
        "QUIC resume must reconnect immediately without 8s IDLE_TIMEOUT stall (took {:?})",
        t_resume.elapsed()
    );
    wait_until("bob sees home up again after resume", || {
        bob_client.status().unwrap().is_up("home")
    });

    drop(bob_client);
    bob.shutdown().unwrap();
}
