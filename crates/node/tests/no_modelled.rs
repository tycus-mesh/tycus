//! The production daemon never builds the simulator's modelled crypto.
//!
//! `mesh-core`'s `modelled` feature (stand-in keys and signatures, the
//! malicious-router hook) is enabled only by the simulator (`mesh`), which
//! lives in its own workspace (`sim/`) so Cargo never unifies the feature
//! into this one. This test asks Cargo for the feature graph of `node`'s
//! normal and dev builds (the daemon and the binary its integration tests
//! run), for every feature combination of `node` and every target platform.

use std::process::Command;

#[test]
fn production_and_test_builds_have_no_modelled_crypto() {
    let out = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "tree",
            "-p",
            "node",
            "--all-features",
            "--target",
            "all",
            "-e",
            "normal,dev,features",
            "--prefix",
            "none",
            "--locked",
        ])
        .output()
        .expect("run cargo tree");
    assert!(
        out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree = String::from_utf8(out.stdout).expect("utf-8");
    assert!(
        tree.lines().any(|l| l.starts_with("mesh-core feature")),
        "the check must see mesh-core's features:\n{tree}"
    );
    assert!(
        tree.lines().any(|l| l.starts_with("node-testkit ")),
        "the check must see node's dev-dependencies:\n{tree}"
    );
    let bad: Vec<&str> = tree
        .lines()
        .filter(|l| l.starts_with("mesh-core feature \"modelled\""))
        .collect();
    assert!(bad.is_empty(), "node's normal or dev build enables {bad:?}");
    for sim in ["mesh ", "bench ", "bench-core ", "openmls-be "] {
        assert!(
            !tree.lines().any(|l| l.starts_with(sim)),
            "node depends on the simulator crate {sim}:\n{tree}"
        );
    }
}
