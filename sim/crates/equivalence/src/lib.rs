//! Simulator-vs-real-node equivalence tests (`tests/`).
//!
//! The real side runs the production `node` binary, built in the production
//! workspace without the simulator's `modelled` feature. This workspace
//! enables that feature on `mesh-core` (and links the `node` library into
//! the test client with it), so it must never run a `node` binary it built
//! itself: `scripts/equivalence.sh` builds the daemon in the production
//! workspace and passes its path in [`BIN_ENV`].

use std::path::PathBuf;

/// The environment variable naming the production `node` executable.
pub const BIN_ENV: &str = "NODE_DAEMON_BIN";

/// The production `node` executable. Panics, naming the runner script,
/// when [`BIN_ENV`] is unset or does not name a file.
pub fn node_bin() -> PathBuf {
    let Some(p) = std::env::var_os(BIN_ENV) else {
        panic!(
            "{BIN_ENV} is not set: run these tests with scripts/equivalence.sh, \
             which builds the production node binary and sets it"
        );
    };
    let p = PathBuf::from(p);
    assert!(
        p.is_file(),
        "{BIN_ENV}={} is not a file: run these tests with scripts/equivalence.sh",
        p.display()
    );
    p
}
