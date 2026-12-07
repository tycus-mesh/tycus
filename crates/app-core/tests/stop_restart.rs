//! In-process teardown and restart across distinct data directories
//! (`app_core::stop`, `Embedded::shutdown`, and resettable node clock).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tempfile::tempdir;

#[test]
fn stop_allows_switching_data_dirs_and_restarting_in_same_process() {
    // Stopping before start is an idempotent no-op.
    assert!(!app_core::is_started());
    app_core::stop().unwrap();
    assert!(app_core::me().is_err());

    let tmp = tempdir().unwrap();
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    let dir_a_str = dir_a.to_str().unwrap();
    let dir_b_str = dir_b.to_str().unwrap();

    // 1. Start node A, mutate persisted chat.db state, and register a listener.
    let me_a = app_core::start(dir_a_str, "Alice").unwrap();
    assert!(app_core::is_started());
    assert_eq!(me_a.name, "Alice");
    let ticks_a = Arc::new(AtomicUsize::new(0));
    let ticks_a_cb = ticks_a.clone();
    app_core::on_change(move || {
        ticks_a_cb.fetch_add(1, Ordering::Relaxed);
    })
    .unwrap();
    assert_eq!(app_core::set_name("Alice Phone").unwrap(), "Alice Phone");
    assert_eq!(app_core::me().unwrap().name, "Alice Phone");
    assert!(ticks_a.load(Ordering::Relaxed) >= 1);

    // Re-calling start with the same dir returns the running node; another dir is refused.
    assert_eq!(app_core::start(dir_a_str, "ignored").unwrap().id, me_a.id);
    assert!(app_core::start(dir_b_str, "Bob").is_err());

    // 2. Stop A cleanly (idempotent on second call) and verify listener stops firing.
    app_core::stop().unwrap();
    app_core::stop().unwrap();
    assert!(!app_core::is_started());
    assert!(app_core::me().is_err());
    let ticks_a_after_stop = ticks_a.load(Ordering::Relaxed);

    // 3. Start node B on a second data_dir in the same process.
    let me_b = app_core::start(dir_b_str, "Bob").unwrap();
    assert!(app_core::is_started());
    assert_ne!(me_b.id, me_a.id, "distinct data_dir has its own NodeId");
    assert_eq!(me_b.name, "Bob");
    let ticks_b = Arc::new(AtomicUsize::new(0));
    let ticks_b_cb = ticks_b.clone();
    app_core::on_change(move || {
        ticks_b_cb.fetch_add(1, Ordering::Relaxed);
    })
    .unwrap();
    assert_eq!(app_core::set_name("Bob Phone").unwrap(), "Bob Phone");
    assert!(ticks_b.load(Ordering::Relaxed) >= 1);
    assert_eq!(
        ticks_a.load(Ordering::Relaxed),
        ticks_a_after_stop,
        "stopped node A's listener must not fire after stop"
    );
    app_core::stop().unwrap();

    // 4. Switch back to node A in the same process and verify persisted state.
    let me_a2 = app_core::start(dir_a_str, "ignored").unwrap();
    assert_eq!(me_a2.id, me_a.id);
    assert_eq!(me_a2.name, "Alice Phone");
    assert!(app_core::status().unwrap().issuer.is_none());
    app_core::stop().unwrap();

    // 5. Wipe node A's directory (verifying chat.lock / node.db are released)
    //    and start a fresh identity in the same path.
    std::fs::remove_dir_all(&dir_a).unwrap();
    let me_fresh = app_core::start(dir_a_str, "Fresh Alice").unwrap();
    assert_ne!(me_fresh.id, me_a.id);
    assert_eq!(me_fresh.name, "Fresh Alice");
    app_core::stop().unwrap();
    assert!(!app_core::is_started());
}
