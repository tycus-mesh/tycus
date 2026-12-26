# Datagram link wire format, version 2

This is what goes on a datagram link (LoRa, UDP) between neighbors. This document and [`crates/mesh-link/tests/vectors.txt`](../crates/mesh-link/tests/vectors.txt) define it.

An implementation that passes every vector encodes, decodes and authenticates frames identically. To exchange messages it must also follow [Behaviour](#behaviour). Timing values are a link's configuration and are not specified here.

Stream links (QUIC) don't use these frames.

## Conventions

- Integers are big-endian.
- An **address** is 2 bytes and identifies an interface on one medium. No two interfaces on one medium may share one. Each interface's address is explicitly configured or ephemeral. When no address is configured, the interface chooses a uniformly random 2-byte address on each fresh start, avoiding collisions with any other local interface on the same medium; a resume after a stop keeps its address (Stopping and starting an interface). Nobody checks how an address was chosen, and two interfaces on different nodes can collide by chance (Address collisions). Explicit `addr` configuration overrides remain supported for static setups and tests; at most one interface on a medium is on at a time ([app.md](app.md) §8). An interface that overrides its medium's radio parameters ([enroll.md](enroll.md) §4, Overrides) is still on that medium for this rule.
- A node proves which address is its own with a LinkHello ([net.md](net.md), LinkHello), which **binds** the address to its node id at each receiver.
- A **transfer** is one network message sent by one interface. It is named by (sender address, boot epoch, sequence number).
- The **sequence number** comes from one counter per interface, shared by broadcasts and acknowledged transfers. It starts at 0 when the interface starts afresh and wraps after 65535.
- The **boot epoch** is 2 bytes chosen when an interface starts afresh. It must differ from the ones that interface used within its neighbors' memory of finished transfers (a link parameter).
  - An interface starts **afresh** at its first start since its node started, and when a settings change made it a different link. A start after a stop, with the node still running and the link the same, **resumes**: the interface keeps its boot epoch and its sequence counter, which the node held in memory through the stop (Stopping and starting an interface).
  - It must come from persisted boot counters (one write per fresh start of an interface). An interface starting afresh takes one past the latest boot epoch its node has stored, for any of its interfaces or as a restore's floor ([backup.md](backup.md) §5), in serial order (Earlier boot epochs), and 0 only when the node has stored none. A neighbor remembers the node by its address, which the same radio keeps under another interface name, so one counter per name would repeat an epoch when a name changes or comes back. An epoch so repeats only after the node has taken 65536, by fresh starts of any of its interfaces and by sequence numbers running out (below): a node with two radios uses two a restart.
  - Before its sequence number would repeat within one boot epoch, an interface takes the next boot epoch and restarts its sequence at 0. It keeps its bindings and requests a signed LinkHello for the new epoch. A receiver waits for this hello before accepting ordinary data at that epoch.
  - That epoch must be persisted too, so the counter stays past it. It is persisted in the step after it is taken. A crash inside that step lets the next boot take the same epoch again, once per 65536 transfers at most; its first transfers are then taken for duplicates when their fragment counts match, as with any repeated epoch.
  - Feedback and replies must match the original epoch of the outstanding transfer. A repair round keeps that epoch even if a broadcast advances the interface’s counter.

## On the medium

```
ciphertext | tag (8 bytes on radio)
```

- The **tag** `T` is the first 8 bytes of `HMAC-SHA256(auth_key, frame_bytes)` over the **plaintext** frame bytes. A medium may configure a longer tag, up to 32 bytes; every frame on it then carries that length (`tag_len`).
- **Which `auth_key`.** Reply (type 7) uses the message-specific `reply_key` below. Probe (type 5) and Pong (type 6) use the `pair_key` of their two nodes. Every other frame (`Data`, `Ack`, `Nack`) is authenticated with the medium's `link_key`.
- The **link key** is 32 bytes, shared by everyone allowed on the medium. A node receives it when it joins the network.
- **Outer SIV encryption (zero overhead).** Before transmission, `frame_bytes` is encrypted using a Synthetic-IV (SIV) construction derived from the medium's `link_key` and `T`:
  1. Derive a 32-byte encryption key from `link_key`: `enc_key = HKDF-SHA256(salt = ASCII("tycus-link-enc-v2"), ikm = link_key, info = ASCII("key"))`.
  2. Derive a 12-byte IETF ChaCha20 nonce from the transmitted `tag_len`-byte tag `T`: `nonce = SHA-256(ASCII("tycus-link-nonce-v2") || T)[..12]`.
  3. Encrypt `frame_bytes` with IETF ChaCha20 (RFC 8439, initial block counter 0) under `(enc_key, nonce)` to obtain `ciphertext`, and transmit `ciphertext || T` (0 extra bytes on air).
- **On receive.**
  1. If the received unit is shorter than `tag_len` bytes, drop and count it.
  2. Split `ciphertext` and the trailing `tag_len`-byte tag `T`.
  3. Decrypt `ciphertext` under `(enc_key, nonce(T))` to recover candidate plaintext `frame_bytes`.
  4. Inspect `frame_bytes[0]` (must have version nibble `2` and a valid frame type) to dispatch `Data`/`Ack`/`Nack` vs `Reply`/`Probe`/`Pong`, look up `pair_key` or `reply_key` if needed, and verify `T == HMAC-SHA256(auth_key, frame_bytes)[..tag_len]` in constant time before accepting or mutating any state.
- A unit whose tag doesn't verify is dropped and counted. Nothing in it is used.
- On LoRa through an RNode, ciphertext plus tag is at most 254 bytes. The RNode adds its own 1-byte header on air.
- **Security model and limits.**
  - **Outsiders without `link_key`** see bytes indistinguishable from uniform random (length and timing aside): frame types, link addresses, boot epochs, sequence numbers, `LinkHello` credential chains, `Announce` gateway addresses, `group_tag`s, and capabilities are all hidden from passive eavesdroppers who do not hold `link_key`.
  - **Deterministic SIV retransmission linkability:** Because `T` is a deterministic MAC of `frame_bytes` and `nonce` is derived from `T`, an exact retransmission of identical plaintext `frame_bytes` (such as an ARQ repair frame or a repeated ACK/Reply) produces identical `ciphertext || T`. Any change to `frame_bytes` changes `T` and uses a fresh ChaCha20 keystream.
  - **Insiders holding `link_key`** share the outer encryption key and can still decrypt the outer layer of every frame (including `Probe`, `Pong`, and `Reply` headers) and forge link-keyed frames (`Data`, `Ack`, `Nack`). The `pair_key` and `reply_key` tell nodes apart, so only the two nodes of a pair can make a valid `Reply`, `Probe`, or `Pong` tag. Chat messages remain encrypted end to end above this layer ([mls.md](mls.md)).
  - **Replay protection:** A recorded unit still verifies if replayed. A receiver ignores ordinary data outside the bound epoch, the bound (or recently remembered) node's own LinkHello from an earlier epoch, and any Data or LinkHello transfer whose same-epoch sequence number is already in or behind that peer's replay history (Earlier boot epochs).
  - **The link key is never rotated** by the protocol: a revoked device keeps it until every node is re-provisioned by hand ([enroll.md](enroll.md) §5).

### Pair key

Two nodes share one 32-byte pair key on each medium, which either can compute from its own seed, the other's public key and the medium's link key, with no exchange. The salt keeps a Reply from one medium from verifying on another.

1. **Own X25519 private key:** the first 32 bytes of SHA-512 of the node's Ed25519 seed ([net.md](net.md), Conventions), the same bytes RFC 8032 §5.1.5 clamps into the signing scalar. X25519 clamps them in turn (RFC 7748 §5).
2. **Peer's X25519 public key:** the birational map of RFC 7748 §4.1 applied to the peer's Ed25519 public key. Take *y* from the key's 32 bytes, little-endian with bit 255 cleared, and encode u = (1 + y) / (1 − y) mod p, with p = 2²⁵⁵ − 19, as 32 bytes, little-endian. The peer's key has passed strict verification of its LinkHello, so it isn't of small order and *y* isn't 1.
3. **Shared secret:** X25519(own private key, peer's public key), 32 bytes. Both nodes get the same value. It can't be all zero (RFC 7748 §6.1) for a key that passed step 2; a node that gets all zero anyway binds nothing.
4. **Pair key:** HKDF-SHA256 (RFC 5869) with the medium's link key as salt, the shared secret as input key, and info `pair-key` || the lower node id || the higher node id (16 bytes each, compared bytewise), 32 bytes long.

The key changes only with the link key, so it needs no state and survives restarts. It gives no forward secrecy, which a hop reply doesn't need.

## Frames

The first byte of the plaintext frame is `version << 4 | type`. This is version 2. A receiver drops any other version and any unknown type.

### Data (type 1)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | `0x21` |
| 1 | 2 | sender address |
| 3 | 2 | boot epoch |
| 5 | 2 | sequence number |
| 7 | 1 | fragment index, from 0 |
| 8 | 1 | fragment count, 1 to 255 |
| 9 | 1 | frames still to follow in this burst |
| 10 | 1 | receiver count *n* |
| 11 | 2*n* | receiver addresses |
| 11 + 2*n* | rest | fragment bytes |

- The message is the fragments joined in index order. Every fragment but the last fills the frame. A message is at least one fragment, which may be empty.
- **No receivers** means an unacknowledged broadcast: receivers reassemble it and send no feedback.
- **Listed receivers** each owe feedback. A node that isn't listed ignores the frame.
- "Frames still to follow" lets a receiver wait for the end of a burst before answering. In a repair round it counts only that round's frames.
- Invalid: index not below the count, count of 0, "to follow" not below the count, or a receiver list longer than the frame.

### ACK (type 2)

Exactly 9 bytes. The sender of this frame holds every fragment of the transfer.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | `0x22` |
| 1 | 2 | sender address (the receiver of the transfer) |
| 3 | 2 | address of the transfer's sender |
| 5 | 2 | the transfer's boot epoch |
| 7 | 2 | the transfer's sequence number |

### NACK (type 3)

The sender of this frame lacks some fragments of the transfer.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 9 | as ACK, with `0x23` |
| 9 | 1 | fragment count *t*, 1 to 255 |
| 10 | ⌈*t*/8⌉ | bitmap: fragment *i* is missing if bit *i* mod 8 (least significant first) of byte *i*/8 is set |

- Invalid: a count of 0, a bitmap of the wrong length, a bit set at or past the count, or no bit set.

### Reply (type 7)

The network layer's reply to one acknowledged transfer ([net.md](net.md), Custody). The sender of this frame is a receiver the transfer listed. For each acknowledged transfer:

1. Compute `digest = SHA256(message)` over the complete ordered network message as transmitted, including its stamped age. The sender hashes the bytes before fragmentation and the receiver hashes the bytes delivered by reassembly.
2. Compute `reply_key = HMAC-SHA256(pair_key, ASCII("tycus-radio-reply-v2") || digest)`, using the full 32-byte digest with no separator or terminator.
3. Tag the encoded Reply frame under `reply_key` using the medium's configured tag length. Keep the delivery's digest with its decision through durable commit, and verify using the original outbound transfer. The digest adds zero bytes to the frame.

**Upgrade.** Type 4 is retired. New nodes refuse it and older nodes drop type 7 as unknown. Upgrade both ends of each radio hop together. A mixed pair may exchange data and ACKs, but cannot complete radio custody. Its outstanding messages stay owed and follow normal retry or alternate-link handling.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 9 | as ACK, with `0x27`: sender address (the receiver of the transfer), address of the transfer's sender, the transfer's boot epoch, the transfer's sequence number |
| 9 | 1 | reply: 2 Accepted, 3 Rejected, 4 Busy (the type bytes of the stream link reply, [net.md](net.md)) |
| 10 | 0 or 1 | for Rejected, the refusal code; for Busy, the deferral code ([net.md](net.md)); nothing for Accepted |

- Exactly 10 bytes for Accepted and 11 for Rejected or Busy. There is no detail string.
- Invalid: any other reply byte, or a length that doesn't fit it. A code the receiver of the frame doesn't know is a compatibility failure, never a guess, as on a stream link.

### Probe (type 5) and Pong (type 6)

Lightweight liveness probe for a down binding when custody work is owed to its neighbor (Liveness). Exactly 9 bytes plus the pair-key tag (17 bytes on radio). Both are tagged with the pair key of the two nodes, not the link key.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | `0x25` (Probe) or `0x26` (Pong) |
| 1 | 2 | sender address |
| 3 | 2 | destination address |
| 5 | 2 | probing sender's boot epoch |
| 7 | 2 | nonce (chosen fresh per Probe, echoed in Pong) |

- **Probe:** sent with exponential backoff (starting at `max(30 s, 4 * probe_air / duty)`, jittered ±25%, doubling up to `Imax`) while the binding is down and custody work is owed to the peer with no other live link up. Sending a Probe does not run ARQ, does not count toward silent give-ups, and does not reset the LinkHello timer.
- Probe nonces increase from 1 through 65535 within the sender’s boot epoch. After exhausting them, the interface relies on LinkHello recovery until its epoch advances. A lost Pong is recovered by the next probe, which carries a new nonce.
- A receiver checks the pair-key tag, destination, and exact bound epoch. It remembers the highest probe nonce seen for that peer, address, and epoch across rebindings. A higher nonce can refresh **heard** and request a Pong once per three quarters of the local initial probe interval. A rate-limited nonce is consumed. Repeated or older nonces have no effect.
- At most 16 Pongs wait for transmission per interface. A newer response for an address replaces its queued Pong. If all slots are occupied by other addresses, the next probe gives the sender another opportunity.
- A pair-authenticated Pong provides **heard us** evidence once when its destination, the local epoch, and the outstanding nonce all match before the next scheduled probe time. A stale Pong leaves the silence timer alone.

## Behaviour

### Unbound addresses

A node ignores every frame from an address it hasn't bound ([net.md](net.md), LinkHello), except Data frames of a broadcast (no receivers listed), since a LinkHello is always one ([net.md](net.md), LinkHello, "When it is sent"). Unbound broadcasts use an isolated budget (at most 8 concurrent multi-fragment partials across all unbound senders combined, at most 10 fragments per broadcast to fit a two-credential v5 LinkHello on the smallest supported radio, and fragment 0 must start with the LinkHello byte `0x59`); anything else from an unbound address is dropped. A broadcast gets no feedback, so nothing answers it, and an acknowledged (listed-receiver) LinkHello is dropped.

### Earlier boot epochs and replay window

A binding admits ordinary data only at the epoch in the peer’s latest accepted LinkHello. A broadcast at a different epoch can carry a new LinkHello. Only the verified hello can change the binding. Until then, other data at that epoch gets no delivery, feedback, or liveness credit. Epochs use 16-bit serial order (RFC 1982). Sequence numbers within an epoch increase from 0 to 65535 and use ordinary integer order.

For each remembered peer, address and boot epoch, the receiver records the exact 16-bit transfer sequences whose messages the network layer verified: those it newly accepted, and duplicates of ones it already holds. A recorded sequence's frame cannot be replayed once reassembly has forgotten the transfer. A bitmap needs at most 8 KiB per entry. An unseen sequence can complete even after a much higher one. A recorded sequence can receive retry feedback for a retained completion of the same fragment count, or finish a partial of that count already in progress. A newly accepted message earns radio liveness, except a LinkHello, which its own bind credits, and an announcement the neighbor did not originate. A direct announcement counts each time it is accepted, including when a stream also carries it, so a neighbor's periodic announcement refreshes its binding. Duplicates, rejected messages and third-party announcements earn no liveness credit.

A verified LinkHello binds its signed address and epoch. The receiver remembers the last 1,024 signed hello IDs per address, peer and epoch across unbinding. Each interface holds up to 128 remembered entries with at most two per peer. When both of a peer’s address slots are occupied, a third address can replace a down binding. A peer with two live addresses can move again once a slot goes down or expires. A different peer can still bind the same address with a fresh signed hello.

**Compatibility.** The frame encoding stays the same. An older sender can roll its epoch without requesting a hello. An updated receiver can resume delivery once the sender’s next periodic signed hello binds the new epoch. If an older sender wraps its probe nonce within one epoch, new receivers rely on LinkHello recovery for that neighbor until the epoch advances. Each receiver enforces freshness locally.

### Receiving data

- A receiver keeps the fragments of each transfer until it has them all, then hands the message up once.
- A listed receiver hands the completed message up immediately so verification and durable commit can finish before its feedback slot. On the final frame of a sole receiver’s burst, outgoing traffic waits for that slot. Otherwise a fragment reserves up to two more burst gaps, two feedback floors and eight receiver slots. Once local traffic is waiting, only the current burst can extend the reservation as its remaining frame count falls. After that slot has had a turn, queued local traffic goes ahead of further feedback if it has the airtime to go; while it has none, feedback keeps going first.
- The receiver retains at most 2,048 completed transfers until their configured expiry, with a SHA-256 digest truncated to 64 bits per fragment. A retry extends neither the completion’s lifetime nor the binding’s silence timer. Completed unbound broadcasts release their reassembly storage immediately.
- The receiver keeps separate partials for different fragment counts under the same transfer name. Each sender gets up to four incomplete messages and, at the full radio budget, at most half the available bytes. A hello from an address at an epoch not bound yet counts only against other unbound partials of that address, so what sits under the address at its bound epoch cannot keep a restarted neighbor's hello out. Multi-fragment messages carry data in every fragment. When space runs short, the receiver reclaims less advanced partials first, oldest on ties. Unbound sources can only displace unbound partials. Idle partials expire within the configured retention horizon or 60 seconds, whichever is shorter, at the next sweep.
- A listed receiver sends an ACK or its cached Reply when it holds the message, and a NACK with any gaps. Without new fragments it schedules at most the configured number of feedback rounds. A radio with a duty limit spends at most one quarter of its airtime allowance on NACKs and repeated acknowledgements or Replies. A retry whose slot has no allowance is skipped.
- **When it answers.** After the last frame of the burst, receivers answer in the order they are listed, each in its own slot. With `left` frames still to follow, a receiver at position *p* waits `left × burst gap + floor + p × slot + jitter`, with jitter random in 0 to floor. This keeps listed receivers from colliding, even when they can't hear each other.
- **NACK suppression.** A multicast receiver that hears another co-listed receiver's NACK for the same incomplete transfer and fragment count in this round, whose union bitmap covers all its own gaps, may stay silent. Unicast transfers never accept overheard NACKs. This is safe only because of the union rule below.

### Sending

- One acknowledged transfer is in flight per interface. Broadcasts don't wait for it to finish, but on a shared radio medium they wait, like everything but feedback, for the feedback window of the round in flight, until that round settles (below).
- A message too large for one transfer to all its receivers (receivers and fragments are limited to 255, and each listed receiver takes 2 bytes of every frame) is sent in several transfers, each to as many of the receivers as fit.
- After the last frame of a round, the sender waits for every listed receiver's slot, then settles the round:
  - a receiver that ACKed, or whose Reply was taken (Replies, "Taking one"), is done;
  - feedback counts only from a receiver still listed, addressed to this interface, with the original boot epoch and sequence of the active transfer;
  - a NACK from a receiver that already ACKed in this round is ignored;
  - a NACK whose fragment count isn't the transfer's is ignored, and that receiver counts as silent.
- **Settling early.** A sender may settle a round without waiting out the remaining slots:
  - **on ACKs,** as soon as every listed receiver still pending has ACKed it or had its Reply taken (Replies, "Taking one"), provided no receiver had already answered before the round's last frame went out. Either is final whatever else was heard during the round: that receiver holds every fragment;
  - **on a NACK,** as soon as every listed receiver still pending has answered it and at least one of the answers is a NACK, but only if the receivers heard the round out before answering. A NACK from one that didn't may name a fragment still on its way. A sender that can't be sure (an answer came before the round's last frame went out, or other traffic, a Reply included, held the round's frames up) waits instead.

  A receiver that suppressed its NACK never answers, so such a round is settled when the wait is over. Once the round has settled, nothing more is waited for: the sender's next frames (a repair round, the next transfer, a broadcast) contend for the medium by carrier sense like any other frame, on a shared radio medium too. Every receiver the round listed has used its slot by then, so a repair round can't land in one.
  - A receiver may be relaying the message by then, with its own neighbors answering out of the sender's hearing, so the sender's next frames can collide there. That costs a repair round or, after a give-up, a later resend: the message stays owed (Giving up).
  - **Duty-cycle pacing.** On a duty-limited medium (`duty < 1.0`), the link layer enforces a sliding-window transmit airtime budget (1-hour window) across every transmitted frame, delaying the next frame until budget opens without shortening ARQ timers.
- **Union repair.** The next round resends the union of all gaps reported, to the receivers not yet done. If nobody reported gaps, it resends everything. A NACK is tagged with the link key, so any key holder can forge or replay one under a listed receiver's address and force repair rounds, up to the cap on rounds; while it does, that receiver isn't counted silent.
- **Giving up.** A receiver silent for several rounds in which nobody NACKed is given up on after a configured number of rounds. So is everyone left after a configured cap on rounds. The network layer is told which receivers failed, and treats each as a hop with no reply: the message stays owed and goes again in a later transfer ([net.md](net.md), Custody). A receiver silent through its absent rounds counts a silent give-up (one given up on only at the cap, while still answering, doesn't count). The third silent give-up in a row (`DOWN_AFTER = 3`) puts its binding down: no datagram link to it counts as up until it is heard again (Liveness below; [net.md](net.md), LinkHello). Transient collisions and fades lose whole transfers without immediately tearing down a live binding. Proof the receiver hears this interface, or a LinkHello binding it again, clears the count. Nothing about this is on the wire: a later resend is a new transfer.

### Address collisions

No two interfaces on one medium may share an address (Conventions), but nothing on the wire prevents it. Ephemeral random addresses collide by chance, and addresses set by hand can collide too. Among *n* nodes with random addresses on a medium, the chance of a collision is about *n*² / 131,072: 0.3% for 20 nodes, 2.4% for 57.

- **The neighbors can't tell.** Each LinkHello that passes rebinds the address to its own node, whatever its epoch (Earlier boot epochs), so the binding flips between the two nodes at their hellos. Frames from both are taken as the bound node's: their feedback and data mix, the other node's Replies fail their tag check (Pair key), and hops to the address are lost or go to the wrong node, which is safe (every message is signed by its source) but unreliable.
- **The two nodes can, so one of them reports it.** A node never binds its own address. A node that takes a LinkHello that passes its checks ([net.md](net.md), LinkHello), signed by another node, for the address of its own interface on that medium, reports the collision in its status ([app.md](app.md) §6, `Status`), naming the other node. That hello binds nothing and has none of a binding hello's effects: no link comes up, the timer isn't reset (reset 2) and no revocation digest is compared. The node doesn't change its address by itself: the operator changes one of the two.
- **Only nodes that hear each other see it.** Two nodes at one address that are hidden from each other but share a neighbor go unreported, while that neighbor's binding flips between them.
- The report also shows an address takeover ([net.md](net.md), Known gaps) that the node whose address it is hears.

### Liveness

The network layer keeps each binding up or down ([net.md](net.md), LinkHello, "Liveness"). The link layer tells it:
- **heard** refreshes the silence timer. Evidence includes a fresh completed broadcast from the bound epoch, an admitted Probe, and any two-way evidence below. An overheard ACK or NACK, a duplicate fragment, and an unsolicited Pong provide no evidence. After three announce periods without fresh evidence the address is unbound.
- **heard us** also brings a down binding up and clears its silent give-ups. Evidence includes a LinkHello accepted by the binding, a newly completed message addressed to this interface in the bound epoch, the first usable ACK or NACK from a pending receiver for the active transfer, a verified custody Reply, or a matching outstanding Pong. Repair rounds still process subsequent feedback for the transfer.
- **given up for silence** (Sending, "Giving up"), which puts the binding down at the third such give-up in a row (`DOWN_AFTER = 3`).

Broadcasts carry the messages nobody acknowledges: LinkHellos and Announces ([net.md](net.md), Routing). An Announce from an unbound address is dropped like anything else but a LinkHello (Unbound addresses).

### Stopping and starting an interface

An interface runs on a device, such as an RNode on a serial port. It **stops** when the device is lost: the device reports an error that isn't about one frame (a frame the device couldn't send or queue is only that frame lost), or its byte stream ends. The node keeps running, and its other interfaces are unaffected. When an interface stops:
- **Its datagram links go down,** so routes move to other links or are lost ([net.md](net.md), Routing). Tree branches stay, and what is owed to its neighbors stays owed: it goes over another link that is up, or waits until the interface starts again ([net.md](net.md), Neighbors and links). The neighbors' offers are kept, unused while no link to them is up.
- **Its attempts in flight end as lost hops.** The transfer in flight, and every Reply it still waits for, end as hops with no reply for each receiver: the message stays owed and is offered again over whichever link reaches the neighbor ([net.md](net.md), Custody, "No reply"). They aren't silent give-ups (Sending, "Giving up").
- **Its own send queue is dropped:** broadcasts, feedback, and the Replies it owes as a receiver. So are the feedback slots it still had to answer and a whole message it hadn't handed up yet. A broadcast is made up by a later one, and a lost Reply only makes its sender offer the message again, which is answered as a duplicate with Accepted. The network layer's queue for each neighbor is kept.
- **It sends and receives nothing** until it starts again, and no hop is given to it.
- **Its link state is kept in memory** while the node runs, for a resume (below): its bindings (each address's node, key, chain and boot epoch), its own boot epoch and sequence counter, and what it holds as a receiver (partial messages and its memory of finished transfers, with the answer it gives each: an ACK, or its Reply; they age as usual). Nothing in flight is kept. A network revocation taken while it is stopped drops the kept bindings it names, as on a started interface ([net.md](net.md), Network revocation).

Its neighbors hear nothing from it meanwhile. Their bindings of it go down at their second silent give-up if they send to it, and are dropped after 3*P* of silence, as for any neighbor that goes quiet ([net.md](net.md), LinkHello, Liveness).

It **starts** once its device is open and configured with the medium's parameters. A start either resumes or is fresh (Conventions).

**A resume** is a start after a stop, with the node still running and the interface still the same link (A settings change, below). Its neighbors see no restart:
- **It takes no boot epoch and writes no counter.** Its address, its epoch, and its sequence number go on from where they stopped. It sent nothing while stopped, so no (epoch, sequence) names two transfers, and the persisted counter is already at or past every epoch it used (Conventions).
- **Its kept bindings are up again,** each heard as of the start, with no silent give-up counted, and the datagram link to each neighbor comes up ([net.md](net.md), LinkHello, "Link-up"): routes through the neighbors count again and what is owed to them goes out. A kept binding is not proof the neighbor still hears this interface. One whose neighbor is gone, or has dropped its own binding of this interface, goes down at the second silent give-up in a row, like any other (Sending, "Giving up").
- **Its hello timer starts as at any start** ([net.md](net.md), LinkHello, "When it is sent", reset 1), so its LinkHello goes out soon after, at the epoch it kept. A neighbor that still holds this interface's binding up takes that hello as a repeat: nothing changes there, and frames go both ways from the moment of the start. A neighbor whose binding went down during the stop brings it up on that hello, or on the first frame addressed to it (Liveness). A neighbor that dropped the binding after 3*P* of silence binds afresh on it and answers (reset 2); a first binding drops no offers.
- **Late answers name nothing.** Feedback or a Reply for a transfer that ended at the stop finds no transfer in flight and no reply awaited, and changes no outcome (Sending; Replies, "Taking one").
- **A neighbor that restarted during the stop** is seen as any restarted neighbor: its frames at its later epoch are taken (Earlier boot epochs), and its hello rebinds it.

The device is only a modem: the address, the keys, the epoch and the sequence counter are the node's. So a start resumes whichever device opens, the one that was lost or another at the same port.

A resume refuses no replay. The epoch doesn't move, so frames recorded before the stop are frames of the current epoch, replayable like any other within it ([net.md](net.md), Known gaps). In the other direction the interface kept its memory of finished transfers, so it takes nothing again that it wouldn't have without the stop.

**A fresh start** is the first start since the node started, or the first after a settings change that made the interface a different link. It is as after a restart: the interface takes a new boot epoch from the persisted counter, writing the counter (Conventions), draws a fresh uniformly random 2-byte address if none is explicitly configured (avoiding collisions with other local interfaces on the same medium), starts its sequence at 0 with no bindings, and starts its hello timer (reset 1). Its neighbors see a later epoch than the one they bound, so they rebind it, or bind it afresh if silence already dropped the binding; they drop its offers ([net.md](net.md), Routing, "A restarted neighbor") and reset their own timers (reset 2). A node restart keeps no link state: every interface of a restarted node starts afresh, since its route table and its sequence counters are gone and its neighbors must learn that. An interface whose device is missing when the node starts starts stopped, and takes no epoch until it starts.

**Retrying.** A stopped interface tries to open and configure its device again after a delay. A try that fails before the device is configured is a failed try, not an error that stops the node. The delay is 1 s after the first stop, doubling after each try that fails and each stop that comes before the delay resets, up to 30 s. It goes back to 1 s only once the interface has stayed started for Imin: by then its LinkHello has gone out. A device that keeps failing soon after it opens starts at most every 30 s plus however long it stays up.

**A settings change** to an interface's medium, transmit power or address, where the node allows one while it runs ([app.md](app.md) §8), stops the interface if it is started, as above, and starts it again with the new settings. The next try comes at once, and the retry delay goes back to its first value. A try under way with the old settings is discarded, and the device it opened, if any, is closed. Whether the next start resumes depends on what changed:
- **The same link:** only its transmit power changed, or it was turned off and on (Off), or nothing the neighbors can tell (its cost). The next start resumes.
- **A different link:** its address changed, or its medium, or any radio parameter but transmit power, an override included. The kept link state is discarded with the change, and the next start is fresh. Its bindings were of neighbors on the old medium, or name it at the old address, and its neighbors must take it for new. A node may also start afresh for a change to its own link timing (the reference node does when the configured hello interval changes).

**Off.** Overrides of the medium's radio parameters are settings too. Turning an interface off, where the node allows it ([app.md](app.md) §8), stops it if it is started, as above, discards any try under way, and makes no further tries until it is turned on. Turning it on is a settings change: with nothing else changed, the interface resumes. An interface that is off takes no boot epoch.

**What a start costs.** A resume costs the neighbors that hear it one hello and the own announce behind it on the air, and no reaction: no rebinding, no dropped offers, no replay. A fresh start costs every neighbor that hears it a restart reaction: a hello of its own, the withdrawal and regain of routes through the node, and a replay of what it missed. The backoff bounds how often a failing device starts, so a device that keeps failing costs a hello per start. Settings changes are not bounded by it: each that makes a different link is one restart reaction.

### Replies

- **Sending.** A receiver listed in an acknowledged transfer replies to it once the network layer has decided the message ([net.md](net.md), Custody). When the Reply goes depends on whether the receiver has ACKed the transfer by then:
  - **Decided before its ACK: the Reply is its feedback.** The receiver sends the Reply in its feedback slot in place of the ACK. A Reply says what an ACK says, that the receiver holds every fragment, and the outcome with it. It sends that Reply again in its slot of every later round of the transfer whose fragment matches the completed transfer's digest: the sender repeats a round to a receiver only when it took no answer from it. Sent in a slot, a Reply is feedback and doesn't wait for the medium. This applies to both sole and multicast receivers, since completed messages are handed up at once while outgoing non-feedback transmissions wait out the active feedback window (Receiving data).
  - **Decided after its ACK: the Reply follows.** The receiver sends the Reply once, and it waits for the medium (and any active feedback window) like data. It doesn't repeat it: later rounds of that transfer get the ACK again.
- **Taking one.** The transfer's sender takes a Reply only if it comes from the address of a receiver the transfer listed, is addressed to this interface, names the epoch and sequence of a transfer still waiting for that receiver's reply, and its tag verifies under the reply key for the intended peer and the exact bytes the sender transmitted. Anything else is dropped; a bad tag is counted. The first Reply that passes is the outcome, and later ones are ignored: a Reply repeated as feedback after it was taken names a transfer that no longer waits. While the transfer is still in flight to that receiver, the Reply also counts as its ACK in the current round, and as an answer to settle that round early on (Sending, "Settling early"): the receiver decided the message, so it holds all of it, and a lost or missing ACK costs no resend.
- **Either order works with either peer.** Whether a Reply comes in a feedback slot or after an ACK, and whether a sender settles early, changes no frame. A sender that settles a round only at the end of its wait, or only when nothing else was heard, takes a Reply sent in the slot as the outcome and as that round's ACK, and settles as it always did. A receiver that always ACKs first and replies after every slot has passed is answered as before: its ACK settles the round, and its Reply is taken within the reply wait.
- **Replays.** A recorded Reply authenticates one peer pair, transfer name, outcome and exact message. Since the boot epoch comes from a persisted counter and a resumed interface goes on from its sequence number (Conventions), (boot epoch, sequence number) repeats only after 2³² transfers of an interface. If a transfer name and fragment count do repeat while a receiver still remembers the earlier transfer (after a wrap crash or address collision), the receiver checks the incoming fragment's digest against the completed transfer before repeating its Reply: on a mismatch it answers with an ACK and no Reply, so the sender resends after its reply wait rather than taking the earlier transfer's outcome.
- How long a sender waits for a Reply is the network layer's ([net.md](net.md), Custody). Waiting for one doesn't hold the interface's one acknowledged transfer in flight: the next may start once the round settles.

## Test vectors

[`crates/mesh-link/tests/vectors.txt`](../crates/mesh-link/tests/vectors.txt) holds, one per line:

- `frame`: valid plaintext frames, each preceded by a comment with its fields;
- `sealed`: SIV-encrypted frames (`ciphertext || tag`) under `key`, including a 324-byte and a 600-byte message split into LoRa frames;
- `bad-frame`: byte strings a decoder must refuse;
- `bad-seal`: byte strings the v2 SIV decrypt / tag check must refuse;
- `pair-key`: the X25519 public keys and the pair key of alice and bob on the file's link key, from the seeds in [`crates/mesh-core/tests/vectors.txt`](../crates/mesh-core/tests/vectors.txt). An implementation must get it from either side's seed;
- `reply`: Reply frames from bob to alice, SIV-encrypted under `key` and authenticated with the reply key for the five message bytes `68656c6c6f`. Probe and Pong vectors authenticate with the pair key under the same outer `key` SIV encryption.

The first line that isn't a comment is the link key used for every other tag in the file.
