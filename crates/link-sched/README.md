# link-sched

The send queue for each neighbor: one sans-IO `Scheduler`, shared by the daemon, the radio link and the simulator. An entry is owed to a neighbor, not a link. The link is chosen when the entry goes out. The scheduler turns each hop's outcome into a verdict, and only `Accepted` completes custody.

- **Implements:** custody and hop outcomes in [spec/net.md](../../spec/net.md) and [spec/delivery.md](../../spec/delivery.md).
- **Code:** `src/lib.rs` (`Scheduler`), `src/driver.rs` (glue between core messages and scheduler requests).

Back to [ARCHITECTURE.md](../../ARCHITECTURE.md).
