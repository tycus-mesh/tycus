# Delivery

What the network promises a sender, how long a message lives, how long each kind of state is kept, and how a sender learns the outcome. Message formats are in [net.md](net.md) and [link.md](link.md); this document sets the rules they serve.

"Must", "should" and "may" are used in their usual specification sense.

## 1. Service model

**The network promises:**
- **Attempt for a lifetime.** A message is forwarded hop by hop toward every subscriber of its group (or to its one destination, for unicast) until it is delivered or its lifetime ends.
- **No duplicates.** A message is delivered to an application at most once per node while its dedup record lasts (section 3).
- **An outcome signal, where one applies.** The sender learns "stored" or "delivered" from one ack (section 5). No ack within the lifetime means the attempt failed. The network never reports failures. Groups of three or more that no mailbox serves get no signal.
- **Recovery for the absent, where a mailbox serves the group.** A member away longer than the lifetime gets its messages from the mailbox (section 6).

**It does not promise:**
- delivery order;
- delivery after the lifetime where no mailbox serves the group;
- that a removed member stops receiving before its revocation has propagated ([net.md](net.md), Revocation).

There is one delivery model, with no per-message modes.

## 2. Message lifetime

- **What it covers:** transit and short outages along the path. It does not cover a member's absence: that is the mailbox's job (section 6).
- **Rule:** a deployment sets the default lifetime to about **twice the expected time to propagate across its network**, end to end under normal load.
- **Who sets it:** the source, per message, from its configured default ([net.md](net.md), Age and lifetime). Nodes may use different defaults.
- **Bounds:** at most 7 days, the protocol constant in net.md. A node may set lower maximums for kinds it keeps small.
- **Hop-local control messages** (joins, prunes, link hellos, and revocation sync requests) travel one hop. A source must give them a fixed lifetime of **60 s**, whatever the data lifetime is. That covers one hop with its retries. Soft state is refreshed by sending a new message, never by keeping an old one alive. A receiver refuses one with a longer lifetime (`LifetimeTooLong`), so their dedup records last only that long. Revocations that cross the tree carry the data lifetime, like every other message.
- **Seqno requests** cross several hops but also get a fixed **60 s**: a request that hasn't brought the target's answering flood by then is replaced by the requester's next one ([net.md](net.md), Routing). A receiver refuses one with a longer lifetime, as for hop-local control.
- **Announces** cross the network but aren't hop-local or custody. Their lifetime is **3*P***, three announce periods, and is also how long the routes they make last ([net.md](net.md), Routing). A receiver refuses one above **1 day**, which bounds how long a made-up origin holds a route-table entry.

**Consequence:** an outage longer than the lifetime is not recovered inside the network. A mailbox recovers it, or it is lost.

**Guidance (informative).** The expected propagation time differs by orders of magnitude between media:
- **IP only:** seconds to tens of seconds.
- **LoRa, measured at SF9 without a duty limit** (results/r4b/hardware.md): a hop takes 1–9 s on an idle link and 3–18 s behind one queued message, depending on bandwidth (125–500 kHz) and size. A neighbor that restarts adds about one LinkHello interval (about 40–80 s). A few hops at 125 kHz, with some queueing and one restart, propagate in about 2 minutes, so about **5 minutes** of lifetime.
- **LoRa with a duty-cycle limit:** the link layer enforces the medium's sliding 1-hour transmit airtime budget across all radio frames (hellos, announces, data and link feedback; [link.md](link.md), Sending). Tight duty limits (such as EU868 1%) stretch queueing delays under load, so deployments on duty-limited media need longer default lifetimes than unconstrained media.

Failover after a lost root stretches these times.

## 3. State and how long each kind lives

Nothing in the network is kept longer than a message's lifetime plus the dedup slack. Only a mailbox keeps messages longer.

| State | On | For | Kept until | Bounded by |
|---|---|---|---|---|
| Dedup record (key + digest) | every node | recognizing copies | local expiry + slack | lifetime |
| Outbox entry | every node | custody: a message owed to a neighbor | the neighbor accepts or refuses it, it expires, or the branch is closed by a prune, soft-state expiry or a revocation (not by losing links). An accepted or refused entry is kept without its bytes until expiry + slack, so the message isn't offered to that neighbor again | lifetime; per-neighbor quota |
| Replay copy | every node | recovering a branch that missed a message (no room in its queue, or no link to it), a reroute, a restarted node. A hop that goes unanswered or is given up on by the link layer isn't one: the outbox entry stays | evicted oldest first, or expiry | replay quota; lifetime |
| Tree branch | on-tree nodes | where to forward | refreshed, or soft-state expiry | refresh interval |
| Route entry | every node | routes ([net.md](net.md), Routing) | its announce's local expiry; volatile | 1,024 origins beyond the node's neighbors; announce lifetime ≤ 1 day |
| Mailbox entry | mailbox nodes | members away longer than the lifetime | the mailbox's retention: 30 days, with a byte cap per group; commits are evicted last | retention policy |

- **Dedup slack** covers age that honest hops under-count: wire time, rounding, and a clock checkpoint lost in a crash. It must exceed the node's clock checkpoint granularity plus the expected under-count, and must be small next to the lifetime: a slack greater than a tenth of the node's default data lifetime is a configuration error.
- **Why dedup must last the whole lifetime:** a copy can arrive any time until it expires, through a lost-reply retry, a replay or a reroute. A node that forgot the message early would accept a late copy as new, forward it and deliver it again. The bound stays small because the lifetime is short.
- **Settled outbox entries grow with rate.** An accepted or refused entry is kept without its bytes for its message's whole lifetime, so a node holds about rate × lifetime × neighbors of them: under 1 MB at LoRa rates, but about 8–10 MB for a relay forwarding 1 message a second to two neighbors at the default 6 h lifetime. A node that runs short of space answers `StorageLow` ([net.md](net.md), Hop requests and replies); nothing is lost. Only a re-offer needs the entry, and only a replay re-offers, so the entry could be forgotten once the replay cache no longer holds its message.

## 4. Custody and durability

- **Custody per hop.** A node owes each neighbor the messages it accepted for it, until one of these happens: the neighbor accepts or refuses the message, the message expires, or the branch is closed by a prune, soft-state expiry or a revocation ([net.md](net.md), Custody). Losing every link to the neighbor ends nothing: what is owed waits for a link.
- **Who says `Accepted`.** The receiver of a hop (the neighbor the message was sent to) replies `Accepted` to the neighbor that sent it. That completes one hop and moves custody to the receiver. It is not an end-to-end signal: the source learns only that its first hop accepted. End-to-end outcome is section 5.
- **`Accepted` means durable.** A node must not reply `Accepted` until the message, its dedup record and its outbox entries are committed to storage that survives a restart. The one exception is an announce, which is never custody: it is answered once the route table has taken or ignored it ([net.md](net.md), Routing).
- **Every node is durable.** A neighbor never re-sends what a node has accepted, so a node that lost accepted messages in a restart would lose them silently.

## 5. Delivery signal

- **One ack per message:**
  - **If a mailbox serves the group,** the mailbox acks "stored" once the message is in its log. This holds for any group size, two-person groups included. The recipient does not ack. Where several mailboxes serve the group, the first `Stored` to arrive is the ack, and later ones change nothing.
  - **Otherwise,** the recipient acks "delivered", in two-person groups only.
  - **Groups of three or more with no mailbox** get no signal.
- **Authenticity.**
  - **The recipient's ack** is an MLS application message, so it is authenticated end to end. The sender takes it only where it applies: from the one other member of a two-person group no mailbox serves ([mls.md](mls.md) §4).
  - **The mailbox's ack** is signed by the mailbox node, which the group currently lists ([mls.md](mls.md)). The mailbox isn't an MLS member, so it can't authenticate inside the group.
- **Failure is inferred.** No ack by the message's expiry plus slack means the attempt failed. The sender retries as a new message with the same application-level id. After a set number of attempts ([mls.md](mls.md) §4) it reports "not delivered". The network sends no failure reports.
- **Duplicates from retries** are absorbed by the receiver's dedup on sender and application-level id.
- **A late ack** turns "not delivered" into "stored" or "delivered".

## 6. Absence

When a node returns after being away:
1. **Push.** It re-joins its trees. The nearest node still on each tree replays its window to it, minus what was already accepted. That covers absences shorter than the lifetime, as far as that node's replay quota reaches.
2. **Pull.** The node asks the group's mailbox for everything after the last message it received, and puts the answer into its inbox. That covers the rest.

Relays forward the pull and its replies like any unicast, and hold nothing for an absent node. The mailbox's own rules are in [mailbox.md](mailbox.md).

**Unicast is bounded like any other traffic:** by size, lifetime and per-neighbor queue quotas. It has no rate limit of its own, and no gate beyond network membership: every sender is an admitted node that can be revoked ([enroll.md](enroll.md)). A node may rate-limit as local policy (`RateLimited`).

**Minimum unicast a node must accept:** a payload of at least 16 KiB, with a lifetime of at least 10 minutes. A node may accept more. Anything that must travel by unicast ([mls.md](mls.md) Welcome, [mailbox.md](mailbox.md) Batch) must fit this minimum.

## 7. How other mesh protocols bound this state (informative)

| Protocol | Dedup bounded by | Long-term holding |
|---|---|---|
| Reticulum | **count:** up to 1,000,000 packet hashes, in two generations swapped at 500,000 (`RNS/Transport.py`, `hashlist_maxsize`) | none in transport; LXMF propagation nodes hold messages for 30 days |
| Meshtastic | **count:** a fixed array of records, at least 100, sized by the node limit. The oldest record is reused, with no time limit (`src/mesh/PacketHistory.cpp`) | none |
| BPv7 (RFC 9171) | bundle lifetime | custody transfer is not part of the base protocol |
| Tycus | **time:** lifetime + slack (sections 2 and 3) | the mailbox (section 6) |

Delivery state in the network is short-lived everywhere. Long-term holding, where it exists, sits at a few dedicated nodes.
