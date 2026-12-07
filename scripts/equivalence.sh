#!/usr/bin/env bash
# Simulator-vs-real-node equivalence tests (R5, R6).
#
# Builds the production `node` binary in the production workspace (the
# repository root, where `mesh-core`'s `modelled` feature is never enabled),
# then runs the simulator workspace's `equivalence` tests against it. The
# simulator workspace must not build the daemon itself: Cargo would unify
# `modelled` into it.
#
#   scripts/equivalence.sh                 # both tests
#   scripts/equivalence.sh --no-capture    # extra args go to `cargo nextest run`
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}

# In a target directory of its own. The integration suites build `node`
# with test failpoints at $TARGET/debug/node, and cargo rewrites that file
# on every build: sharing it, one section running beside the other could
# swap the binary under the other's tests (see `full` in
# .forgejo/workflows/ci.yml).
NODE_TARGET=$TARGET/equivalence-node
CARGO_TARGET_DIR=$NODE_TARGET cargo build --manifest-path "$ROOT/Cargo.toml" -p node --locked
BIN=$NODE_TARGET/debug/node
[ -x "$BIN" ] || { echo "equivalence.sh: no node binary at $BIN" >&2; exit 1; }

# nextest runs the two test files at once (see `integration` in
# scripts/test-all.sh).
NODE_DAEMON_BIN=$BIN cargo nextest run --manifest-path "$ROOT/sim/Cargo.toml" -p equivalence --locked "$@"
