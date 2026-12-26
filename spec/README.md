# Tycus specs

The single source of truth for what Tycus does: behaviour, wire formats and requirements. A second implementation follows these documents and their test vectors.

| Spec | Covers |
|---|---|
| [net.md](net.md) | The network message format, validation, routing by signed announces, trees, custody, revocation, the radio hop handshake and radio liveness, age and lifetime, and hop requests and replies on stream links |
| [enroll.md](enroll.md) | Network membership: roles, credentials and chains, invitations, the enrollment exchange, removal and re-rooting, the inviter link and gateways |
| [link.md](link.md) | Datagram links (LoRa, UDP): frames, link tags and pair keys, the ARQ, hop replies |
| [mls.md](mls.md) | Tycus's profile of MLS (RFC 9420): parameters, roles, envelope, application messages, joining, removing and leaving, ordering |
| [app.md](app.md) | The interface between an application and its own node: requests, the inbox, trust, the Unix socket binding |
| [mailbox.md](mailbox.md) | The optional mailbox: joining a group, storage and retention, the "stored" ack, pulling |
| [media.md](media.md) | Encrypted media and attachments: chunked AEAD blobs, `Plain::Attachment`, the `msg-blob/1` QUIC protocol, mailbox blob storage and eviction, and app transfer RPCs |
| [backup.md](backup.md) | Identity backup and restore: encrypted `.tycus` file format (Argon2id + ChaCha20-Poly1305), recovery passphrase, sanitized `chat.db` export, counter advancement, and MLS leaf/epoch recovery |
| [vault.md](vault.md) | Local vault, passcode/biometric unlock, and encryption at rest: `MasterKey` hierarchy, `vault.meta` slots, wrapped `node.key`, SQLCipher `node.db`/`chat.db`, encrypted `media_cache/`, Cold Lock, and crash-safe initialization |
| [push.md](push.md) | Optional iOS push notifications: zero-metadata `tycus-push` relay HTTP API, ES256 APNs HTTP/2 delivery and auto-cleanup, abuse prevention, and `msg-push/1` home server registration |
| [delivery.md](delivery.md) | The delivery model: what the network promises, message lifetime, how long each kind of state lives, durability, acks, absence |

## License

The Tycus specifications are licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). Copyright (c) 2026 Circuit Dojo LLC.
