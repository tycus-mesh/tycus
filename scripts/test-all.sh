#!/usr/bin/env bash
# Every check the repository has, in both workspaces (the production one at
# the repository root, the simulator's in sim/), in four sections:
#   quick        fmt and clippy for both workspaces, and every unit test:
#                seconds to a minute or two, no real-time waits;
#   integration  the daemon's integration suites: real processes, sockets,
#                crash injection and real timeouts (minutes);
#   simulator    the simulator and benchmark tests;
#   equivalence  the simulator against the production daemon binary.
#
#   scripts/test-all.sh                # everything, in that order
#   scripts/test-all.sh quick          # one section (or several)
#
# CI (.forgejo/workflows/ci.yml) runs `quick` on every pull request and all
# four on master and on release tags. Exits on the first failure. The
# integration and equivalence sections need cargo-nextest
# (`cargo install cargo-nextest --locked`).
# `--locked`: a Cargo.lock out of step with a manifest is a failure, not
# something to rewrite on the way past. Sections can run side by side (CI
# runs equivalence beside the others): the tests take their loopback ports
# through node_testkit::reserve_port, which keeps processes apart, and
# equivalence builds its node binary in its own target directory.
set -euo pipefail
cd "$(dirname "$0")/.."

quick() {
    echo "== quick: fmt, clippy"
    cargo fmt --all --check
    cargo fmt --all --check --manifest-path sim/Cargo.toml
    cargo clippy --locked --workspace --all-features --all-targets -- -D warnings
    # The relay build a router runs: the daemon without the chat app.
    cargo clippy --locked -p node --no-default-features --all-targets -- -D warnings
    cargo clippy --locked --manifest-path sim/Cargo.toml --workspace --all-features --all-targets -- -D warnings

    echo "== quick: unit tests"
    # app-core's integration test needs the node binary: integration.
    cargo test --locked --workspace --exclude node --exclude app-core
    cargo test --locked -p app-core --lib
    # mesh-core's simulator-only tests.
    cargo test --locked -p mesh-core --features modelled
    # The daemon's unit tests, and the guard that it never builds the
    # simulator's crypto. With the integration suites' features, so the two
    # sections share one build.
    cargo test --locked -p node --features test-failpoints --lib --bins --test no_modelled
    # Encryption-at-rest vault & SQLCipher checks (feature-gated off from `node`'s
    # default features so OpenWrt router builds keep plain SQLite).
    cargo test --locked -p identity --features at-rest --lib
    cargo test --locked -p node --features at-rest --lib -- vault sqlcipher_smoke_tests
    cargo test --locked -p node --features at-rest --test r21_vault
}

integration() {
    echo "== integration: the daemon's integration suites"
    # nextest, not `cargo test`: it runs every test in its own process, all
    # at once, where `cargo test` runs one test file after another. These
    # tests mostly wait on real timeouts, so that is minutes against
    # seconds. They take their ports through node_testkit::reserve_port,
    # which keeps processes apart.
    cargo nextest run --locked -p node --features test-failpoints --no-fail-fast --tests -E 'kind(test)'
    cargo nextest run --locked -p node --features at-rest,test-failpoints --no-fail-fast --test r21_vault
    # The facade end to end, beside a real node process (the binary the
    # suites above built).
    NODE_BIN="${CARGO_TARGET_DIR:-$(pwd)/target}/debug/node" \
        cargo nextest run --locked -p app-core --test '*'
}

simulator() {
    echo "== simulator: tests"
    cargo test --locked --manifest-path sim/Cargo.toml
}

equivalence() {
    echo "== equivalence"
    scripts/equivalence.sh
}

[ $# -gt 0 ] || set -- quick integration simulator equivalence
for section in "$@"; do
    case "$section" in
    quick | integration | simulator | equivalence) ;;
    *)
        echo "usage: $0 [quick] [integration] [simulator] [equivalence]" >&2
        exit 2
        ;;
    esac
done
for section in "$@"; do
    "$section"
done

echo "== passed: $*"
