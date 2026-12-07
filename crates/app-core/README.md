# app-core

The node and the MLS chat inside an application's process: the UI-agnostic facade bound by [crates/app-ffi](../app-ffi/README.md) and the Flutter app in [app/](../../app/README.md).

- **Code:** `src/lib.rs` (node/chat lifecycle, interfaces, invites, conversations), `src/media.rs` and `src/media_server.rs` (encrypted media cache and local playback server), `src/profiles.rs` (multi-profile management), `src/vault.rs` (encryption at rest and unlock).

## License

Copyright (c) 2026 Circuit Dojo LLC. Licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`). See the repository root [LICENSE](../../LICENSE) for the full licensing map and trademark terms.

Back to [ARCHITECTURE.md](../../ARCHITECTURE.md).
