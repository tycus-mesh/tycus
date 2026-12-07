# Tycus

Tycus is a self-hosted, delay-tolerant, end-to-end encrypted group messenger for small private networks over IP (QUIC) and optional LoRa radios (RNode). There are no central servers, accounts, or phone numbers: you operate your own home node on a Linux or FreeBSD server, Raspberry Pi, or OpenWrt router, and enroll devices with single-use invitation tokens.

## Highlights

- **End-to-end encrypted group chat:** RFC 9420 Messaging Layer Security (MLS), supporting post-quantum hybrid `ML-KEM-768 + X25519` groups, encrypted media attachments (photos, videos, voice notes), and post-compromise key rotation ([spec/mls.md](spec/mls.md), [spec/media.md](spec/media.md)).
- **Post-quantum QUIC + delay-tolerant LoRa mesh:** Hop-by-hop custody with hybrid `X25519MLKEM768` QUIC links, signed-announce loop-free routing, optional RNode LoRa links with duty-cycle pacing, and optional store-and-forward mailboxes ([spec/net.md](spec/net.md), [spec/link.md](spec/link.md), [spec/mailbox.md](spec/mailbox.md)).
- **Local encrypted vault & backups:** Always-on at-rest encryption in the app (`SQLCipher` + HKDF/ChaCha20-Poly1305; opt-in via `--features at-rest` for headless CLI nodes, omitted on OpenWrt) and Argon2id-encrypted `.tycus` identity backups ([spec/vault.md](spec/vault.md), [spec/backup.md](spec/backup.md)).
- **Constrained-hardware friendly:** Sans-IO Rust protocol core (`mesh-core`, `link-sched`) shared across the daemon (`node`), OpenWrt router builds, Flutter mobile/desktop app (`app/`), and discrete-event simulator (`sim/`).

## Getting started

- **Run a self-hosted home node:** see [docs/home-node-quickstart.md](docs/home-node-quickstart.md).
- **OpenWrt router builds:** see [scripts/openwrt/README.md](scripts/openwrt/README.md).
- **FreeBSD amd64 cross-builds:** run [scripts/freebsd/build.sh](scripts/freebsd/build.sh) (requires `clang` and `lld`).
- **Flutter app (iOS, Android, Linux):** see [app/README.md](app/README.md).

## Building and testing from source

Requires the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml).

```sh
# Build the daemon CLI (`node`)
cargo build --locked --release -p node --bin node

# Run fmt, clippy, and unit tests across both workspaces
scripts/test-all.sh quick

# Run the discrete-event simulator and daemon equivalence suites
# (`scripts/equivalence.sh` also needs `cargo-nextest`: `cargo install cargo-nextest --locked`)
cargo test --locked --manifest-path sim/Cargo.toml
scripts/equivalence.sh
```

## Documentation & specifications

- [ARCHITECTURE.md](ARCHITECTURE.md) — system layers, crate map, and message lifecycle
- [spec/README.md](spec/README.md) — authoritative protocol specifications (`net`, `link`, `delivery`, `enroll`, `mls`, `mailbox`, `media`, `backup`, `vault`, `app`)
- [docs/home-node-quickstart.md](docs/home-node-quickstart.md) — self-hosted node setup and mailbox configuration
- [docs/export-compliance.md](docs/export-compliance.md) — cryptography inventory and export-compliance record
- [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) — bundled third-party crate and native notices (verified via `scripts/gen-notices.sh --check`)

## Licensing & contributions

Tycus is **open source, not open contribution** — see [CONTRIBUTING.md](CONTRIBUTING.md) and [LICENSE](LICENSE):

- `spec/` — `Apache-2.0` ([LICENSE-APACHE](LICENSE-APACHE))
- Core crates, daemon, simulator, fuzzers, scripts, and tools — `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE))
- Application (`app/`, `crates/app-core/`, `crates/app-ffi/`) — `AGPL-3.0-or-later` ([LICENSE-AGPL](LICENSE-AGPL))

Copyright (c) 2026 Circuit Dojo LLC. All rights reserved. Trademarks are reserved as noted in [LICENSE](LICENSE).
