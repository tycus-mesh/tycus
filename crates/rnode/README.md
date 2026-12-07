# rnode

A driver for RNode_Firmware in host-controlled mode: a KISS codec, the host protocol, a device over a serial port or any byte stream (with an in-memory pipe), and an `info`/`ping` CLI. Results are in `results/r4a_rnode.md`.

Detection and configuration each have a fixed deadline for receiving replies. The reader pauses at 128 queued items. A handshake can retain up to 128 intervening items in arrival order across both phases, then fails if another needs buffering. The serial driver can still block in an operating-system write if a connected device stops accepting output.

- **Code:** `src/kiss.rs`, `src/protocol.rs`, `src/device.rs`, `src/pipe.rs`, `src/bin/rnode.rs`.

Back to [ARCHITECTURE.md](../../ARCHITECTURE.md).
