# mesh-core

The network layer as a sans-IO state machine: one `NetNode` per node. It owns validation, dedup, group trees, custody, the replay cache and capability checks. It does no I/O: a driver (the daemon, or the simulator) supplies links, routes, the clock and storage through the `Env` trait, and persists the rows the core hands it.

- **Implements:** [spec/net.md](../../spec/net.md), and the credentials and chains of [spec/enroll.md](../../spec/enroll.md).
- **Code:** `src/node.rs` (`NetNode`), `src/msg.rs` (wire format), `src/cred.rs` (credentials, chains), `src/retain.rs` (custody and replay), `src/config.rs`. Wire vectors are in `tests/vectors.txt`.
- **Feature `modelled`:** simulator crypto and test hooks, used only by the separate `sim/` workspace.

Back to [ARCHITECTURE.md](../../ARCHITECTURE.md).
