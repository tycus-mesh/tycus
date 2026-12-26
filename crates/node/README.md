# node

The daemon and its CLI: one binary, `node`, that runs `mesh-core` over QUIC and LoRa radio (`radio-link`) links with SQLite storage. Each node event commits in one transaction before any reply or send. A failed commit crashes the daemon, and a restart rebuilds it from the rows. The relay build (`--no-default-features --features serial`) leaves out the MLS chat; without `serial` (a phone app) the node links no serial port library and takes only an application-supplied radio (`lora app`).

- **Implements:**
  - hop requests and replies on stream links, radio link integration, and custody ([spec/net.md](../../spec/net.md), [spec/link.md](../../spec/link.md));
  - durability ([spec/delivery.md](../../spec/delivery.md));
  - the app interface over a Unix socket ([spec/app.md](../../spec/app.md));
  - enrollment ([spec/enroll.md](../../spec/enroll.md)), and the mailbox ([spec/mailbox.md](../../spec/mailbox.md)): configure `mailbox <total bytes>` (1 MiB reserved per group); any enrolled network member's group is admitted up to that capacity, and groups are reclaimed when revoked or when their admin is revoked from the network. Existing groups keep their logs across restarts. A member node pulls from its groups' mailboxes when a link it dials comes up, when it gains a route to a mailbox, or when a non-admin subscribes;
  - encrypted media blob storage and `msg-blob/1` transfers ([spec/media.md](../../spec/media.md));
  - identity backup and restore ([spec/backup.md](../../spec/backup.md)) and local vault encryption at rest ([spec/vault.md](../../spec/vault.md)).
- **Code:**
  - `src/daemon/`: event loop, step engine, store thread, links, routes;
  - `src/store.rs`, `src/persist.rs`: SQLite schema and rows;
  - `src/config.rs`: `node.conf`;
  - `src/chat/`: the MLS chat ([README](src/chat/README.md)).
- **Router build:** `scripts/openwrt/`.

Back to [ARCHITECTURE.md](../../ARCHITECTURE.md).
