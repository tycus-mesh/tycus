# mesh-link

The link layer for datagram media (LoRa, UDP): frames, link tags, the ARQ, and link identity. Stream links (QUIC) don't use it: their hop protocol is in `crates/node`.

- **Implements:** [spec/link.md](../../spec/link.md). Wire vectors are in `tests/vectors.txt`.
- **Code:** `src/frame.rs`, `src/auth.rs`, `src/arq.rs`, `src/ident.rs`.

Back to [ARCHITECTURE.md](../../ARCHITECTURE.md).
