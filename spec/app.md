# App interface

How an application on a device talks to that device's own node. The node is the only thing on the device that speaks the network protocol: it holds the identity key, the links, storage and custody. Applications never touch the network. They ask their node to act, and read what it delivers to them. This interface never crosses the network.

"Must", "should" and "may" are used in their usual specification sense.

## 1. Scope

- **For applications on the same device.** This interface is not a stable public API: requests may change between versions of a node. A public API, for applications from other parties, would use a language-neutral encoding (such as CBOR) and is outside this version.
- **Independent of transport.** Sections 3 to 6 define the messages. Section 7 binds them to a Unix socket. Other bindings, such as one for a device without Unix sockets, carry the same messages.
- **A radio device from the application.** Section 8 lets an application that runs the node in its own process supply the node's radio. It is not a request of §3–§6.

## 2. Trust

- **Whoever can reach the interface has the node's full authority.** That includes issuing capabilities for groups this node administers, revoking members, and creating invitations.
- **The binding must restrict access** to the node's own user. On a Unix socket, that is file permissions on the socket and its directory.
- **No per-application permissions** in this version.

## 3. Connections and applications

- **Applications are named.** An application names itself (a short string) when it connects, and every request on that connection is that application's.
- **Group deliveries go to the application that subscribed** to the group (section 4). One group has one subscribing application on a node.
- **Unicast deliveries** (messages sent to this node, with no group) are sorted by their first payload byte:
  - **0x10–0x1F, mailbox messages** ([mailbox.md](mailbox.md)): the node handles them itself, except `Stored`, `JoinRefused` (reason 3, full), legacy `Refused` for full, and `JoinAck`. Those go to the application subscribed to the group they name, and only if their source is one of that subscription's `mailboxes` (§4). Otherwise they are dropped.
  - **Anything else,** including the MLS layer's envelopes (types 0x01–0x0F, [mls.md](mls.md)): to the application the node's configuration names as its unicast receiver. That application's deliveries wait in its inbox even before it first connects. A node whose configuration names no unicast receiver drops these deliveries: nothing on it reads them.
- **Dropped deliveries** are counted in `Status` by reason.
- **Requests and replies alternate:** one request, then one reply.
- **Connections may be short.** An application that connects, makes one request and disconnects loses nothing. Deliveries wait in its inbox until it acknowledges them (section 5).

## 4. Groups and sending

| Request | Effect | Reply |
|---|---|---|
| `Subscribe { tag, roots, cap, mailboxes }` | Join the group's tree toward the candidate `roots`, in order, presenting the subscribe capability `cap`. `mailboxes` is the group's current mailbox list ([mls.md](mls.md)): at most 8 distinct node ids, excluding this node's own node id. The node pulls from them and accepts `Stored` acks, `JoinAck`, and `JoinRefused` / full refusals only from them ([mailbox.md](mailbox.md)). A repeat `Subscribe` that changes `mailboxes` applies the same pull-round update rules as `SetMailboxes` ([mailbox.md](mailbox.md), §6). A group's admin issues its own (§6). Group deliveries for `tag` go to this application. | `Ok` |
| `Unsubscribe { tag }` | Drop this node's local subscription to the group. If the node is then left with no branch, it prunes upstream ([net.md](net.md), Prune). Undelivered messages for the group are discarded. | `Ok` |
| `GrantPublish { cap }` | Use the publish capability `cap` when publishing to its group. It must name this node. | `Ok` |
| `Send { tag, payload, idem }` | Publish `payload` to the group. | `Sent { msg_id, expires_s }` |
| `SendTo { dest, payload, idem }` | Send `payload` to node `dest` by unicast, within the node's unicast limits (size, lifetime). | `Sent { msg_id, expires_s }` |
| `Resolve { service }` | The nearest node that offers `service`: this node if it does, otherwise the origin with the lowest route metric among those whose announce lists it, ties to the lower node id ([net.md](net.md), Announce, Routing). | `Resolved(node id or none)` |
| `BlobPut { tag, blob_id, path }` | Start uploading the encrypted blob at `path` to a listed mailbox for `tag` over `msg-blob/1` ([media.md](media.md) §6). | `Ok` |
| `BlobGet { tag, blob_id, path }` | Start downloading `(tag, blob_id)` into `path` (resuming on chunk boundaries) from a listed mailbox for `tag` ([media.md](media.md) §6). | `Ok` |
| `BlobStatus { tag, blob_id }` | Progress and outcome of the most recent blob transfer for `(tag, blob_id)` ([media.md](media.md) §6). | `BlobState(...)` |
| `BlobCancel { tag, blob_id }` | Abort an in-flight blob transfer for `(tag, blob_id)` ([media.md](media.md) §6). | `Ok` |
| `SetMailboxes { tag, mailboxes }` | Replace the mailbox list on this application's existing subscription for `tag` (at most 8 distinct node ids, excluding this node's own node id) without changing its candidate roots or subscribe capability. Refused if `tag` is not subscribed by this application. An unchanged list is a no-op. Otherwise preserves the pull cursor and `pulled_from`, updates or discards any in-flight pull round, and starts a fresh round only when catch-up is needed ([mailbox.md](mailbox.md), §6); in-flight `BlobPut`/`BlobGet` transfers keep the list snapshotted when started ([media.md](media.md), §6). | `Ok` |

- **`expires_s`** is the seconds until the message expires, plus the node's expiry slack ([delivery.md](delivery.md) §3). An application that waits for an ack ([mls.md](mls.md) §4) retries after that. It is a duration, so the application needs no clock that agrees with anyone's. A repeat answered from an `idem` key returns the time remaining.

- **Services.** A node offers the services its configuration names, and announces them. A `service` is 1 to 16 bytes of `a`–`z`, `0`–`9` and `-`; any other is refused with `Err`. The name doesn't travel with messages: the application resolves it, then sends with `SendTo`, and the receiving node sorts the delivery by its first payload byte (§3). Several nodes offering one service give anycast: each sender reaches the nearest. Any node can claim a service ([net.md](net.md), Known gaps), so an application authenticates the node it resolved end to end. For example, gateways ([enroll.md](enroll.md) §6) may all offer `gateway`, so that `Resolve` finds the nearest.
- **One application per group.** `Subscribe`, `SetMailboxes`, and `Unsubscribe` for a group another application subscribed to are refused, and so are those for a group this node serves as a mailbox ([mailbox.md](mailbox.md), §3).
- **Idempotency.** Keys are per application. With an `idem` key (16 bytes), a repeat of the same request returns the first `msg_id` and sends nothing. The node must keep each key at least until the message it names expires, and across restarts.
- **Refusals.** A send the node can't take now (no room, low storage, no route for unicast) is answered with `Err`. Nothing is queued, and the application may retry.

## 5. Inbox

| Request | Effect | Reply |
|---|---|---|
| `Next { wait_ms }` | The oldest delivery this application hasn't acknowledged, waiting up to `wait_ms` for one. | `Delivery(Some(d))` or `Delivery(None)` |
| `Ack { src, msg_id }` | The application has durably handled this delivery. The node may then delete it. | `Ok` |

- **A delivery** is `{ msg_id, src, group, payload, meta }`: the network message id, its source node, the group (or none, for unicast), the payload, and optional delivery metadata (`meta`). `meta` is diagnostic/informational (fields mutated by relays are not covered by the source signature): for a live delivery it carries `{ hops, age_ms, via, transport, rssi_dbm, snr_qdb }` (relay hop count where `0` is direct, transit holding time in ms, immediate neighbor node id, `quic` or `lora`, and optional last-hop LoRa RSSI in dBm and SNR in quarter-dB); for a mailbox-pulled delivery it carries `{ mailbox }` (the mailbox node id that served the `Batch`).
- **Only its own.** An application reads and acknowledges only its own deliveries. Acknowledging another application's is refused.
- **Until acknowledged,** `Next` keeps returning the same delivery, across reconnections and restarts. An application that crashes before acknowledging gets it again. Handling a delivery must therefore be idempotent, keyed by `(src, msg_id)`.
- **Inbox limits apply per application.** `max_inbox_rows` defaults to 4,096 unacknowledged rows. `max_inbox` defaults to 16 MiB and charges each row its payload length plus 128 bytes. Each source can use half of each limit, rounded up. In addition, live unicast deliveries arriving through any single authenticated ingress neighbor (`via`) can use at most three-quarters of each limit, rounded down (`limit - ceil(limit / 4)`), so one admitted neighbor using self-generated unicast source keys cannot consume an offline application's entire inbox while an honest relay aggregating multiple senders retains headroom past one source's half share. Group deliveries and mailbox pulls are not charged against the unicast neighbor share. A source's or neighbor's first row can exceed its byte share if the row fits the application's remaining budget. A repeated `(src, msg_id)` already held by the inbox costs nothing. Acknowledging a delivery frees its row and byte charge.
- **Backpressure preserves pending deliveries.** When a new live delivery would exceed a limit, the node replies with `InboxFull` and the sender retains custody. Restart restores the same accounting, including per-neighbor live unicast usage from stored delivery metadata. If a configuration change puts an inbox, source, or neighbor over its limit, existing deliveries remain readable and the node defers new rows against that limit until enough space is free. Mailbox pulls observe the same limits and resume from the last processed entry. [Network custody](net.md) · [Mailbox pulls](mailbox.md#6-pulling)

## 6. Capabilities and administration

| Request | Effect | Reply |
|---|---|---|
| `IssueCap { nonce, node, right, version }` | Issue a capability (format 0x01, [net.md](net.md)) for this node's own group with that `nonce` (its tag is derived from this node's key and the nonce). The same request always yields the same capability. | `Cap(cap)`: the capability's fields (holder, admin key, nonce, right, policy version, signature), from which the node and the application rebuild its format-0x01 bytes |
| `Revoke { tag, nonce, subject, rights, version }` | As the group's admin, revoke `subject`'s `rights` up to `version`, and send the revocation ([net.md](net.md), Revoke). | `Ok` |
| `Invite { flags, ttl_s, offer }` | Create a network invitation whose credential carries `flags` ([enroll.md](enroll.md), §3). Only the origination node or a network admin may invite, and only the origination node may set the *may add* flag. It may embed an application's offer. | `Token(string)` |
| `RemoteInvite { ttl_s, offer }` | Request a single-use standard-node (`flags = 0`) network invitation ([enroll.md](enroll.md), §7), optionally embedding an application `offer`. If this node has its own enrollment listener and authority, it mints locally; otherwise, as a network admin (`MAY_ADD`), it dials its issuer over `msg-admin/1` and returns the minted `msg1:` token. | `Token(string)` |
| `Enroll { token }` | Enroll with the issuer named in `token` ([enroll.md](enroll.md), §4). | `Ok` |
| `RevokeNode { node }` | As the origination node, revoke `node` from the network, and send the revocation ([net.md](net.md), Network revocation). | `Ok` |
| `ResumeDelegatedEnroll` | As a restored origination node, clear the post-restore delegated-enrollment hold (`delegated_enroll_paused`) once administrators and network revocations have been reconciled ([backup.md](backup.md) §5, [enroll.md](enroll.md) §7). | `Ok` |
| `Peers` | This node's neighbors: name, node id, whether a link is up. | `Peers(list)` |
| `ExportNode` | Return a consistent point-in-time CBOR snapshot of this node's enrollment, membership (excluding `mailbox_log` and `app_requests`), `next_msg`, and highest radio `boot` counter directly in memory without writing unencrypted secrets to disk ([backup.md](backup.md) §6). | `NodeSnapshot(bytes)` |
| `Status { rows }` | The node's status and counters, including whether this node may invite new standard nodes (`can_invite`) and whether delegated enrollment is paused after an origination restore (`delegated_enroll_paused`). The contents are diagnostic and may change between versions. | `Status(...)` |

Any request may instead be answered with `Err(text)`.

## 7. Unix socket binding

- **Socket:** `app.sock` in the node's data directory. Only the node's user may access it (section 2).
- **Framing:** each request and reply is one frame: a 4-byte big-endian length, then that many bytes. A frame must not exceed 1 MiB.
- **Encoding:** postcard, applied to the requests and replies of §3–§6 as a tagged union, in the order listed. Section 1 says why this isn't a public encoding.
- **Naming:** the first frame on a connection names the application (section 3): the name as a postcard string of 1 to 64 bytes. It gets no reply. A node that refuses the name answers with one `Err` frame and closes the connection.
- **In-process connections:** an application that runs the node inside its own process may instead get a connection as one end of a connected socket pair, with no path in the filesystem. Everything above except the socket's path and its file permissions applies to it. Such a node binds no `app.sock`, so nothing outside the process can reach it. The binding exists because some platforms' data directories are too long for a socket path.

## 8. App-supplied radio device

An application that runs the node inside its own process may supply the node's radio device: an RNode the application reaches itself, for example over Bluetooth or USB on a phone. This is separate from §7: the radio's bytes never cross the app protocol's binding.

- **The interface.** A `lora` interface whose device is `app` instead of a serial path. Its medium, address and transmit power are configured as for any radio interface ([enroll.md](enroll.md) §4, Radio media; [link.md](link.md), Conventions). A node may have several. Each names a **binding**: which device the application reaches for it (for example a Bluetooth peripheral or a USB device), as a string the node keeps in its configuration and never interprets. No two of a node's `app` interfaces have the same binding. Each has its own address and links, and each is attached separately; fresh starts of all of them take their boot epochs from one count ([link.md](link.md), Conventions). At most one `lora` interface of a node is on per medium: two would hear the same channel, and each would take the other's frames, its own node's hellos among them. Turning one on, or adding one that is on, while another on that medium is on is refused, naming both. An application may instead save an interface it adds off while another on that medium is on.
- **Off.** An `app` interface always names a medium, so one can be added only once the node holds a medium. It may be configured **off**, keeping its device binding and settings: it then opens no device and takes no boot epoch. The application turns it on and off at runtime (Changing its settings).
- **Attaching.** The application attaches one byte stream in each direction: the bytes the node would exchange with an RNode over its serial port, KISS framing included, unchanged. The node runs the same RNode protocol over it as over serial. The interface starts once the RNode on the stream is configured ([link.md](link.md), Stopping and starting an interface).
- **Input bounds.** The phone buffers up to 64 KiB before its input listener attaches. The bridge counts in-flight and queued bytes together against a 64 KiB limit, and the node has a separate 64 KiB limit for unread input allocations. Exceeding a limit ends that stream. A fresh attachment starts with an empty KISS decoder.
- **Until attached,** the interface is stopped, as if its device were missing at start.
- **Detaching is a lost device.** The application detaching, or either stream ending, stops the interface. Attaching again starts it where it stopped: it resumes, with its bindings, at the boot epoch it had ([link.md](link.md), Stopping and starting an interface). The application reattaches whenever it reconnects.
- **Opening the device** means taking an attached stream. The node's own retry delay ([link.md](link.md), Stopping and starting an interface, "Retrying") decides when it takes one, so a stream attached early starts the interface when the delay ends. A try that fails on the stream (the RNode doesn't answer, or refuses the configuration) is a failed try, as on serial: the node closes the stream, so the application sees it end, and the next try takes the next stream attached.
- **Changing its settings.** While the node runs, the application may set the interface's medium (one the node holds), transmit power and address. The change is kept in the node's configuration, so it holds at the next start, and it applies at once: a started interface stops, as if its device were lost, and starts again with the new settings ([link.md](link.md), Stopping and starting an interface, "A settings change"): afresh at a new boot epoch if the change made it a different link (its address, its medium, a radio parameter), and resuming at the epoch it had otherwise (its transmit power, off and on). A settings change on a stopped interface applies at its next try. The settings also include on or off, and overrides of the medium's radio parameters ([enroll.md](enroll.md) §4, Overrides). Turning an interface off stops it, and it doesn't try again until it is turned on ([link.md](link.md), Stopping and starting an interface).
- **Adding and removing.** While the node runs, the application may add an `app` interface, which starts stopped until a stream is attached, and remove one, which stops it, ends its attached stream, and forgets the neighbors bound on it. Removal is refused while it would leave messages owed to a neighbor no other link reaches ([net.md](net.md), Custody); the interface may be turned off instead. Interfaces of other types are configuration, read when the node starts: one added to or removed from the configuration takes effect at the node's next start.
