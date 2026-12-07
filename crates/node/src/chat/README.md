# MLS chat

The MLS layer and the chat CLI (`node chat …`): end-to-end encrypted groups over the daemon's app socket. The group's admin creates it and issues capabilities, admits members (offer, Knock, Welcome) and is the only one who commits. Each CLI command runs once and exits; the daemon on the same machine holds the network side.

- **Implements:** [spec/mls.md](../../../../spec/mls.md).
- **Code:** `mod.rs` (lifecycle, send, receive, acks and retries), `envelope.rs` (wire envelope, offers), `store.rs`, `provider.rs` (OpenMLS storage in the same transactions).

Back to [node](../../README.md) and [ARCHITECTURE.md](../../../../ARCHITECTURE.md).
