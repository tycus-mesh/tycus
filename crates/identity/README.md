# identity

A node's Ed25519 key, its node id, and the mutual TLS built on them.

- **Implements:** the node id, signatures and the TLS part of a stream-link connection in [spec/net.md](../../spec/net.md), and encrypted `node.key` wrapping in [spec/vault.md](../../spec/vault.md) §4.1.
- **Code:** `src/lib.rs` (key file, node id), `src/tls.rs` (certificates, verifiers). Credentials and chains are `mesh-core`'s (`cred`).

Back to [ARCHITECTURE.md](../../ARCHITECTURE.md).
