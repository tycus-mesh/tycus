# radio-link

One radio interface: the `mesh-link` ARQ, link and pair-key tags, bindings by LinkHello, hop replies, duty-cycle pacing and timers, driven by the shared `link-sched` scheduler. It is sans-IO; `src/task.rs` runs it on its own thread. Both the `node` daemon and `radio-xfer` drive it. The caller's API is in the `src/lib.rs` docs.

- **Implements:** [spec/link.md](../../spec/link.md), and the datagram-link part of custody in [spec/net.md](../../spec/net.md).
- **Code:** `src/lib.rs` (`Link`), `src/task.rs`.

Back to [ARCHITECTURE.md](../../ARCHITECTURE.md).
