# Tycus architecture

Tycus is a delay-tolerant mesh network for small groups, over LoRa radios and IP (QUIC). The target is the most constrained device it must run on: an OpenWrt router today, microcontrollers later. Group chat runs on top, with MLS for end-to-end encryption.

This page is a map. **What the system does is specified in [spec/](spec/README.md)**, the single source of truth. The crate READMEs say what each crate is for and which spec it implements. Implementation details live in the code.

## Layers

```
 MLS chat                  crates/node/src/chat     end-to-end encryption, membership
 ───────── app socket (local Unix socket) ─────────
 daemon                    crates/node              event loop, storage, config, links
 network core (sans-IO)    crates/mesh-core         trees, custody, capabilities, dedup
 send queue (sans-IO)      crates/link-sched        per-neighbor queue, hop outcomes
 links                     QUIC: crates/node        datagram: mesh-link → radio-link → rnode
```

| Crate | Role | Spec |
|---|---|---|
| [mesh-core](crates/mesh-core/README.md) | The network layer, as a sans-IO state machine; credentials and chains | [net.md](spec/net.md), [enroll.md](spec/enroll.md) |
| [identity](crates/identity/README.md) | Node keys, node ids, mutual TLS, key wrapping | [net.md](spec/net.md), [vault.md](spec/vault.md) |
| [link-sched](crates/link-sched/README.md) | Per-neighbor send queue, shared by every driver | [net.md](spec/net.md) |
| [mesh-link](crates/mesh-link/README.md) | Datagram frames, link tags, ARQ | [link.md](spec/link.md) |
| [radio-link](crates/radio-link/README.md) | One radio interface | [link.md](spec/link.md) |
| [rnode](crates/rnode/README.md), [lora](crates/lora/README.md) | RNode driver; LoRa airtime model | — |
| [radio-xfer](crates/radio-xfer/README.md) | Hardware tool for radio transfers | — |
| [node](crates/node/README.md) | The daemon, its CLI, QUIC and radio links | [net.md](spec/net.md), [delivery.md](spec/delivery.md), [app.md](spec/app.md), [enroll.md](spec/enroll.md), [mailbox.md](spec/mailbox.md), [media.md](spec/media.md), [backup.md](spec/backup.md), [vault.md](spec/vault.md) |
| [MLS chat](crates/node/src/chat/README.md) | Group chat over MLS | [mls.md](spec/mls.md) |
| [app/](app/README.md), `app-core`, `app-ffi` | Flutter mobile/desktop app and Rust FFI layer | [media.md](spec/media.md), [backup.md](spec/backup.md), [vault.md](spec/vault.md) |
| [node-testkit](crates/node-testkit/README.md) | Real daemons on loopback, for tests | — |
| [sim/](sim/README.md) | Simulator, measurements, equivalence tests | — |

## How a message travels

1. **The MLS chat encrypts the text** and hands it to the daemon on the same machine.
2. **The daemon's core signs it and queues it** for each next-hop neighbor, and commits before anything leaves.
3. **Each hop takes custody.** On both QUIC and radio, the receiver validates, dedups and commits, and only then replies `Accepted` (authenticated per hop on radio; see [spec/link.md](spec/link.md)).
4. **Relays forward along the group's multicast tree,** keeping a replay copy. They never read payloads.
5. **The member's daemon delivers it** to an acknowledged inbox, and the MLS chat checks the sender, decrypts and acks it.

The rules behind each step (validation, trees, custody, age and lifetime, revocation) are in [spec/net.md](spec/net.md).

## Principles

- **No clock agreement.** Messages carry a lifetime and an age, and each node measures time on its own clock.
- **Custody one hop at a time,** and every effect waits until the event is on disk.
- **Relays never read payloads.**
- **Capabilities decide who may join and publish.** A revocation is the only way one ends.
- **Sans-IO cores:** the daemon, the radio link and the simulator drive the same `mesh-core` and `link-sched` code.
- **Simplicity:** the fewest mechanisms that meet the requirement.

## Status

- **Built:** the network core (`net` v5 `CompactRef`), signed-announce routing, the daemon on both QUIC and LoRa radio (RNode driver, duty-cycle pacing, authenticated hop replies), MLS group chat with encrypted media attachments (photos, Opus voice notes, video clips), optional mailboxes, local vault encryption at rest (`spec/vault.md` v2), identity backup/restore, crash-safe persistence, OpenWrt router builds, and the Flutter app (`app/`, `app-core`, `app-ffi`).
- **Protocol limits and open trade-offs:** documented inline in each specification under [spec/](spec/README.md) (such as [net.md](spec/net.md)'s "Known gaps").
