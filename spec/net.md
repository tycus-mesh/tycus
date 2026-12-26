# Network message format, version 5

This is the unit nodes forward, store and deduplicate. Links carry its bytes and never look inside:

- a datagram link (LoRa, UDP) splits it into frames, as [link.md](link.md) describes;
- a stream link (QUIC) sends one message per stream, as [Stream links](#stream-links-hop-requests-and-replies) describes.

This document and [`crates/mesh-core/tests/vectors.txt`](../crates/mesh-core/tests/vectors.txt) define the format.

- **Format.** An implementation that handles every vector as its kind says encodes, decodes, signs and verifies messages identically.
- **Behaviour.** To take part in a network it must also follow [Behaviour](#behaviour).

**Not specified here:**
- timing values and storage sizes (each is a node's own configuration), except the protocol bounds named below and the announce period, which is one for the whole network ([Routing](#routing));
- which link a neighbor is reached over, and the cost a node gives each link to a neighbor (each node's own choice; [Neighbors and links](#neighbors-and-links) and [Routing](#routing) state what must hold whatever the choice);
- what application payloads contain.

## Conventions

- Integers are big-endian.
- `||` is concatenation.
- **H_n(p0, p1, …)** is the first *n* bytes of SHA-256(len(p0) || p0 || len(p1) || p1 || …), where each len is the part's length as a 4-byte integer. Because every part carries its length, `H(“ab”, “c”)` and `H(“a”, “bc”)` differ. Every hash in this document uses H except the node id.
- **Byte strings** compare bytewise (lexicographic, unsigned) wherever an order is used.
- **Signatures** are Ed25519 (RFC 8032) over `domain || fields`, where *domain* is an ASCII string with no length and no terminator. A key's 32-byte seed is the RFC 8032 private key. **Verification is strict**, so every implementation accepts and refuses exactly the same signatures. A verifier must refuse a signature whose S is not below the group order L. It must refuse a public key or an R that is of small order. It must check the cofactorless equation [S]B = R + [k]A. The domains:

  | Domain | Signs |
  |---|---|
  | `msg` | a message's source fields, made by its source |
  | `sig` | a capability, made by the group's admin |
  | `revoke` | a revocation, made by the group's admin |
  | `netrev` | a network revocation, made by the origination node ([Network revocation](#network-revocation-kind-8)) |
  | `cred` | a network credential, made by its issuer ([enroll.md](enroll.md)) |

  Because the domain carries no length, no domain may be a prefix of another. None is today, and a new domain must keep it so.
- **Format versions.** Every signed object (capability, revocation, network revocation record, credential) begins with a **format byte**, inside its signed bytes. The format decides the layout, and so the length. Only format 0x01 exists today. A verifier dispatches on the format, keeps every format still in use, and refuses an unknown one (`Malformed`); a changed layout gets a new format.

## Identifiers

| Name | Size | Definition |
|---|---:|---|
| **Node id** | 16 | The first 16 bytes of SHA-256(`node-id` \|\| public key), with no length prefixes. Each node has one Ed25519 key, and its node id stands for that key. |
| **Group tag** | 16 | H_16(`group`, admin public key, nonce as 4 bytes). The admin picks the nonce, so one admin can run many groups. The tag is a delivery address, derived from no MLS secret. The MLS layer uses it as its group id ([mls.md](mls.md)). |
| **Message id** | 8 | Chosen by the source. It must be unique among that source's messages until they expire, including across restarts. H_8(node id, counter as 8 bytes) with a persisted counter meets this. Exception: a revocation resend's id comes from the record ([Revoke](#revoke-kind-6)). |
| **Message key** | 24 | (source node id, message id): what deduplication keys on. Ids are only unique per source, so one source can never claim, and so suppress, another source's id. For a revocation that isn't a sync request, the key is instead (node id of the record's admin key, H_8(`revmsg`, record bytes)), so every router's resend of one record is the same message. A network revocation is keyed the same way: (origination node id, H_8(`netrevmsg`, record bytes)). |
| **Capability reference** | 8 | H_8(`capref`, capability bytes 0–57, capability bytes 58–121): three parts, with the signed body and the admin signature hashed separately. |

## Message layout

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | `version << 4 \| kind`; this is version 5 |
| 1 | 1 | flags (destination mode, capability mode, auth, router join, and 2-bit priority) |
| 2 | 1 | hop limit |
| 3 | 1 | hops so far |
| 4 | 4 | age, milliseconds ([Age and lifetime](#age-and-lifetime)) |
| 8 | 4 | lifetime, seconds |
| 12 | 8 | message id |
| | 16 | source node id (present only when `auth` is clear; on signed messages derived from the source public key or resolved from `CompactRef`) |
| | 16 | destination: a node id or a group tag (absent for neighbors and for `CompactRef`, where the group tag comes from the cached capability) |
| | 122 | capability (when `cap_mode == 1`) |
| | 8 | capability reference (when `cap_mode ∈ {2, 3}`) |
| | 32 | source public key (when `auth` is set and `cap_mode != 3`) |
| | *n* | payload (all remaining bytes before the trailing 64-byte signature, at most 65,535 bytes) |
| | 64 | source signature (when `auth` is set) |

**Flags:**

| Bits | Name | Meaning |
|---:|---|---|
| 0–1 (`0x03`) | dest_mode | `0` = node id, `1` = group tag, `2` = neighbors (no destination field; never forwarded except `Announce`), `3` = reserved (refused). |
| 2–3 (`0x0c`) | cap_mode | `0` = none, `1` = full 122-byte capability, `2` = 8-byte `cap_ref` with `dest` and `pub` on wire (`router_join` or explicit key), `3` = `CompactRef` (8-byte `cap_ref` omitting `src`, `dest`, and `auth.public`; all three resolved from the receiver's `verified` + `verified_pubs` cache before dedup, or answered `UnknownCapRef` on a miss). |
| 4 (`0x10`) | auth | A trailing 64-byte source signature is present (and `src` is omitted). |
| 5 (`0x20`) | router join | On a join only: the join stands for the branches below its sender, and carries the subscribe capability of one member below ([Subscribe](#subscribe-kind-2)). |
| 6–7 (`0xc0`) | priority | 2-bit unsigned priority (`0` data, `1` control, `2` revocation, `3` revocation sync). |

- Only data and seqno requests are addressed to a node (`dest_mode == 0`; [Kinds](#kinds)).
- **Fixed header size.** 20 bytes on signed messages (36 bytes on unsigned messages); a steady-state `CompactRef` group message carries a **92-byte header** (20 + 8 + 64, saving 35 bytes over v4 and 67 bytes over v3).
- **Fixed offsets.** Every field up to the message id has a fixed offset, so a node holding encoded bytes can rewrite the age (offset 4) and read the lifetime (offset 8) without decoding the rest.

**A decoder refuses:**
- any version but 5, and any kind not listed in [Kinds](#kinds). There is no compatibility path for earlier versions;
- `dest_mode == 3` (reserved);
- `CompactRef` (`cap_mode == 3`) unless `auth` is set, `router join` is clear, and `dest_mode == 1` (group);
- `auth` clear when `cap_mode != 0` or `router join` is set;
- router join on any kind but Subscribe;
- a Subscribe with `cap_mode == 0`;
- a capability whose format byte isn't 0x01, or whose right isn't 1 or 2;
- an empty Revoke payload unless `priority == 3` (`SYNC`);
- a message shorter than its header plus signature (64 bytes when `auth` is set), or a payload exceeding 65,535 bytes.

A decoder never repairs a malformed message.

**What the decoder doesn't check.** These belong to the receiver, in [Receiving](#receiving):
- age against lifetime, and lifetime against the protocol bound;
- whether the kind fits the destination type;
- the payload rules of each kind;
- `hops` against the hop limit;
- whether a capability is valid;
- the source signature.

The vectors' `bad-message` lines test the decoder's rules only.

### Capability (format 0x01, 122 bytes)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | format: 0x01 |
| 1 | 16 | holder's node id |
| 17 | 32 | admin public key |
| 49 | 4 | group nonce |
| 53 | 1 | right: 1 subscribe, 2 publish |
| 54 | 4 | policy version |
| 58 | 64 | admin signature, domain `sig`, over bytes 0–57 |

A capability says that its holder may exercise its right on the group whose tag is H_16(`group`, admin key, nonce). Any node can check it without MLS state, and so every node that checks it learns who holds it.

A capability doesn't expire, and no node reads a wall clock to judge it: a capability ends only when a revocation voids it ([Revocation](#revocation-format-0x01-122-bytes)).

### Revocation (format 0x01, 122 bytes)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | format: 0x01 |
| 1 | 16 | subject's node id |
| 17 | 32 | admin public key |
| 49 | 4 | group nonce |
| 53 | 1 | rights: bit 0x01 subscribe, 0x02 publish; at least one, no other bits |
| 54 | 4 | policy version |
| 58 | 64 | admin signature, domain `revoke`, over bytes 0–57 |

- **Effect.** It voids the subject's capabilities for each named right whose policy version is at most this one. The admin re-authorizes by issuing a capability with a higher version.
- **Per right.** Each right is tracked separately. A newer record (a higher version) replaces an older one for that right only. An older record never overrides a newer one.
- **Valid** only if its group tag is the message's destination and the admin signature verifies.
- **A decoder refuses** a format byte other than 0x01, a record that isn't exactly 122 bytes, a rights byte of 0, and any rights bit other than 0x01 and 0x02.

## Source signature

The source signs these **source fields**, in this order:

| Size | Field |
|---:|---|
| 1 | the message's first byte (`version << 4 \| kind`), so the version is signed |
| 8 | message id |
| 16 | source node id |
| 1 | destination type: 0 node, 1 group, 2 neighbors |
| 16 or 0 | destination (absent for neighbors) |
| 1 | hop limit |
| 4 | lifetime |
| *n* | payload (without its length); for an [Announce](#announce-kind-3), without its last 4 bytes, the metric |

- **A signature is valid** when the node id of the message's public key equals the source, and the signature verifies under domain `msg`.
- **Every message is signed,** whatever its kind, by the node that originates it. On a datagram link the link tag is the medium's, which every holder of the medium key can make ([Known gaps](#known-gaps)), so it can't authenticate a hop, and a source can't know which links its message will cross: a group revocation is forwarded under its admin's signature. Revocation records carry their issuer's own signature as well.
- **The check passes** when the message carries a valid signature. It fails (`Malformed`, step 2 of [Receiving](#receiving)) when the signature is absent or invalid.
- **Not signed, because routers change them:**
  - *hops:* each relay increments it;
  - *age:* each node that holds the message adds its holding time ([Age and lifetime](#age-and-lifetime));
  - *priority:* a router resets it on revocations;
  - *capability or reference:* a router swaps one for the other (see [Capabilities on the way](#capabilities-on-the-way)). The capability names its holder, and on data the holder must be the signed source, so swapping it can't move a right to another node;
  - *an Announce's metric,* its last 4 payload bytes: each node that passes the announce on writes its own metric there ([Routing](#routing)). So a neighbor can claim any metric ([Known gaps](#known-gaps)).
- **The router-join flag isn't signed either**, though no router changes it. A join goes one hop and is never passed on, so only the neighbor that sent it can have set the flag, and the link authenticates that neighbor (on radio, only by the medium key: [Known gaps](#known-gaps)). Setting it changes only how the receiver records the branch ([Subscribe](#subscribe-kind-2)): either way the join must carry a valid subscribe capability.

## Kinds

Every kind is signed ([Source signature](#source-signature)).

| Kind | Name | Destination | Hop limit, hops at origin | Priority | Payload |
|---:|---|---|---|---:|---|
| 1 | Data | node or group | configured (16), 0 | 0 | the application's, opaque |
| 2 | Subscribe (join) | group | 2, 0 | 1 | candidate roots, then a 4-byte revocation digest |
| 3 | Announce | neighbors | configured (16), 0 | 1 | sequence number, address, services, optional compact gateway credential, then the metric |
| 4 | Prune | group | 2, 0 | 1 | empty |
| 5 | Seqno request | node | configured (16), 0 | 1 | the wanted sequence number |
| 6 | Revoke | group | configured, 0 at the admin; 1 on a resend | 2; 3 asks for a sync | one revocation (122 bytes); empty only in a sync request |
| 8 | Network revocation | neighbors | 1, 0 | 2 | one network revocation record |
| 9 | LinkHello | neighbors | 1, 0 | 1 | the sender's radio address and boot epoch, its credential chain, its network revocation digest |
| 10 | Withdraw | neighbors | 1, 0 | 1 | batched route withdrawals: count (1–4), then `(origin 16 B, seq 8 B)` pairs |

Kind 7 is unassigned, and a decoder refuses it like any other number not listed.

A receiver refuses a kind sent to the wrong destination type:
- **NotUnicast** when it is addressed to a node (only data and seqno requests are);
- **Malformed** otherwise.

### Data (kind 1)

- **To a node:** delivered to the application at that node. Unicast needs no capability.
- **To a group:** delivered to local members and forwarded along the group's tree. Valid group data arriving from an active downstream branch whose subscribe capability is not revoked also refreshes that branch's soft-state expiry (throttled to half a refresh period to avoid unnecessary writes). It must carry the publisher's capability or a reference to it ([Capabilities on the way](#capabilities-on-the-way)). Its payload is at most **16,338 bytes**, so that a mailbox can serve it as one entry of a `Batch` within the minimum unicast every node accepts ([mailbox.md](mailbox.md), [delivery.md](delivery.md)). Larger group data is refused (`TooLarge`).

### Subscribe (kind 2)

A join, sent to the next hop toward the group's current root. It creates or refreshes the sender's branch at the receiver. Payload:

| Size | Field |
|---:|---|
| 16 × *k*, 1 ≤ *k* ≤ 4 | candidate roots, in order of preference |
| 4 | the sender's revocation digest for the group |

- **Candidate roots** are the group's, as its Welcome lists them ([mls.md](mls.md), §5). No one signs them on a join ([Known gaps](#known-gaps)), so a join carries at most 4, a protocol constant: the list a relay keeps and passes upstream stays small.
- **Member join.** A node that subscribes and relays for nobody sends a join without the router-join flag, with its subscribe capability. The receiver checks the capability and records the branch as that member's, so revoking the member's subscribe right removes the branch.
- **Router join.** A node that relays for others sets the router-join flag. Any admitted node may send one: there is no router role ([enroll.md](enroll.md), §1). Whether a node relays is its own configuration. Its join stands for every branch below it, and carries the subscribe capability of one member below: its own local member's, or one that a join from below brought. That proves the node serves a member of the group. A node with no member below can't join.
  - The receiver checks the capability: for this group, the subscribe right, signed by the group's admin, and not revoked (`Unauthorized`, `Revoked`). Its holder need not be the join's source.
  - Revoking the holder doesn't remove the router's branch, since others may be behind it. The router's next refresh must carry a capability that isn't revoked, or the branch lapses at soft-state expiry.
  - MLS removal, not this check, is what excludes a member from the conversation.
- **Refused as revoked.** A join, member or router, refused as `Revoked` is answered with the revocation record that covers it, sent to the joiner as a sync request, as on a digest mismatch ([Revoke](#revoke-kind-6): `hops = 1`, priority 3, a fresh message id). A fresh id matters: the joiner may have accepted the record before, from this node, and dropped it since. A relay that dropped the group's revocations learns the revocation this way, instead of rebuilding the group's tree upstream at every refresh.
- **Invalid:** a payload shorter than 20 bytes, whose length minus 4 isn't a multiple of 16, or with more than 4 candidate roots (`Malformed`).

### Announce (kind 3)

A node tells the whole network that it exists, what it offers and, if it is a gateway, where it accepts connections. Announces are what routes are made of ([Routing](#routing)).

**Payload:**

| Size | Field |
|---:|---|
| 8 | sequence number ([Routing](#routing), Timing) |
| 1 | address family: 0 none, 1 name, 4 or 6 |
| 0, 6, 18 or 3 + *m* | the origin's public QUIC host ([enroll.md](enroll.md) §6): for family 4 or 6, 4 or 16 address bytes; for family 1, a name length *m*, 1 to 253, then the name; then a 2-byte port |
| 1 | service count |
| 1 + *n* each | a service name: its length *n*, 1 to 16, then *n* bytes, each from `a`–`z`, `0`–`9` and `-` |
| 0 or 70 | compact gateway credential (`[format 1][flags 1][serial 4][sig 64]`): absent (0 bytes) when address family is 0 or the origin is the network's origination node; present (70 bytes) when address family is non-zero and the origin is a non-origination gateway ([enroll.md](enroll.md) §1–§2) |
| 4 | metric: 0 at the origin; `0xFFFFFFFF` withdraws the route ([Routing](#routing)) |

- **Host names.** A name is a DNS name: dot-separated labels, each 1 to 63 bytes from `a`–`z`, `0`–`9` and `-`, not starting or ending with `-`. A name whose last label is all digits is refused, so the usual IP address forms aren't names. A resolver may still read some names as addresses (hexadecimal forms such as `0x7f000001`); the rules for an IP address apply to what a name looks up to ([enroll.md](enroll.md) §6). A name's port isn't 0. Invitations and the enrollment request write a host the same way ([enroll.md](enroll.md) §3, §4).
- **Invalid** (`Malformed`): another family, a host name that breaks the rule above, a service name length of 0 or above 16, a byte outside the set, a service listed twice, a whole message above **233 bytes**, or a trailing length after the services other than:
  - exactly **4 bytes** (`metric`) when address family is `0`;
  - exactly **4 bytes** (`metric`) or **74 bytes** (70-byte compact credential + 4-byte `metric`) when address family is non-zero. When 74 bytes remain, the compact credential's format byte must be `0x01` and its flags byte must contain no unknown bits (`flags & !0x03 == 0`), else `Malformed`.
- **Size.** At least 130 bytes (no address, no service). At most 233, so it always fits the 235 bytes one LoRa frame carries for a broadcast ([link.md](link.md)): about 0.8 s of air for the smallest on SF9/125 kHz. A non-origination gateway announce carrying its 70-byte compact credential fits in one LoRa frame for IPv4 (206 bytes with no services, 214 bytes with `gateway`), IPv6 (218 bytes with no services, 226 bytes with `gateway`), and DNS names up to 30 bytes (22 bytes with `gateway`).
- **Signing:** signed by its origin. The metric is outside the signature ([Source signature](#source-signature)), so a node can pass the announce on with its own metric under the origin's signature while the compact gateway credential (preceding the metric) remains covered by the origin's signature.
- **At the origin:** the neighbors flag, auth, hop limit configured (16 by default), `hops = 0`, priority 1, a fresh message id, metric 0, and a lifetime of 3*P* ([Routing](#routing), Timing). A receiver refuses an announce whose lifetime is above **1 day** (86,400 s; `LifetimeTooLong`).
- **Gateway authorization.** An announce with no address (`family == 0`) carries no credential chain, and its origin needn't be a neighbor; what a made-up origin without an address can do is bounded by the route table's cap ([Routing](#routing), Cap; [Known gaps](#known-gaps)). When an announce carries an address (`family != 0`), the receiver checks gateway authority against its network's origination key (after step 2's source-signature and network-revocation check, which already refuses a revoked origin with `Revoked`):
  - if the receiver belongs to no network yet (no origination key configured), it refuses the announce (`Unauthorized`);
  - if the origin's public key equals the network's origination key: the compact gateway credential must be absent (0 bytes; every node already holds the origination key), and carrying one is refused (`Malformed`);
  - otherwise (non-origination origin): the 70-byte compact credential must be present (`Unauthorized` if absent), is expanded with implied `subject = auth.public` and `issuer = origination_pub`, must verify strictly under `origination_pub` with domain `cred`, must carry *may gateway* (`flags & 0x02 != 0`), and must name no revoked key (`Revoked` if revoked, `Unauthorized` if invalid or lacking *may gateway*). An identical already-stored announce (`known`) skips re-verifying both signatures while still checking network revocation.
- **Not deduplicated** in the dedup state, and not custody: the route table decides what is new (step 6 of [Receiving](#receiving)). It is carried as [Routing](#routing), Carriage says, never as an acknowledged hop on a datagram link.
- **Delivery:** it goes to the receiver's route table and is never delivered to an application.

### Prune (kind 4)

The sender leaves the branch it holds at the receiver. A node sends one to its old upstream after a reroute. It also sends one upstream whenever it is left with no branch and no local member, however that happened: a prune or soft-state expiry of its last branch, a revocation, or its local member leaving. It then drops the tree.

### Seqno request (kind 5)

A node that lost its route to a destination asks for a newer announce from it, as in Babel (RFC 8966 §3.8.1.1). Its destination is the node whose route was lost (the *target*); its source is the requester.

- **Payload:** the wanted sequence number, 8 bytes, nothing else (`Malformed` otherwise).
- **At the requester:** auth, hop limit configured (16 by default), `hops = 0`, priority 1, a fresh message id, and a fixed lifetime of **60 s** ([delivery.md](delivery.md) §2).
- **Deduplicated** like any message (step 10 of [Receiving](#receiving)), by its ordinary key.
- **Carried like other control:** owed to each neighbor it is sent to, on any link, until that neighbor accepts or refuses it or it expires ([Custody](#custody)), and counted against the per-neighbor control budget.
- **Delivery:** it goes to the receiver's route table and is never delivered to an application. When, where and how it is sent and answered is in [Routing](#routing), Seqno requests.

### Revoke (kind 6)

- **Origin.** The admin applies the record locally, then sends it on the tree like group data (to every live branch and upstream, never back where it came from) with priority 2.
- **Forwarding.** A node forwards a record only if it was newer than what it held for some right. When it forwards one, it sets priority 2.
- **Resends.** A node sends every record it holds to a branch it catches up ([Replay window](#replay-window)) and to a new upstream after a reroute, as well as on a digest mismatch or in answer to a sync request (below). A record forwarded to a branch with no path at the time is stored nowhere else, so these resends are what carry it later. A resend has `hops = 1`, priority 2 and message id H_8(`revmsg`, record), so a node that already holds the record answers it as a duplicate. Its source is the node sending it, and it carries the data lifetime ([delivery.md](delivery.md) §2). So does the answer to a sync request.
- **Sync request.** With **priority 3**, the resend also asks the receiver to answer with its own records; the answer has priority 2 and asks nothing back. A sync request gets a fresh message id, its dedup key is the ordinary (source, id), and its source must be the neighbor it came from. A node answers sync requests at most once a minute per branch. A node that holds no records for the group sends a sync request with an empty payload, which only asks. An empty payload with priority 2 is invalid (`Malformed`).
- **Digest mismatch.** When a join arrives with a revocation digest different from the receiver's, the receiver sends that branch a sync request. A different digest can mean either side lacks records, and the sync request repairs both directions.
- **Storage.** Revocations are security traffic and are never refused for space, but storage is bounded:
  - **Only groups the node carries.** A node keeps revocations only for groups whose tree it is on, or that it administers. It doesn't take a revocation for any other group (`NotOnTree`). When it leaves a group's tree, it drops that group's revocations unless it administers the group, and with them their dedup entries: a dropped record is no longer held, so its resend isn't a duplicate. A later join gets them back through the digest mismatch above. The number of groups holding revocations is therefore bounded by the node's tree limit.
  - **A dedup entry only for a record held.** A record's message key stands for holding it. A record older than the one held changes nothing: it is answered `Accepted`, not passed on, and leaves no dedup entry. The record held, sent again after its entry has lapsed, changes nothing either, and its entry is recorded again. A record replaced under every right it was held for loses its entry with it. So the dedup entries a node keeps for revocations taken from its neighbors never outnumber the records it holds for the group, however many versions arrive. (The admin's own node records each revocation it issues as it does any message it sends.) (A sync request is keyed and recorded as any hop-local message.)
  - **At most 256 revoked subjects per group** (a protocol constant). Beyond that, a revocation is refused with `RevocationLimit`.

### Revocation digest

A node puts its revocation digest for the group in every join, so the upstream can tell when the branch is missing records.

- **Entries.** One entry per revoked right: subject node id (16 bytes) || right bit (1 byte) || that right's newest policy version (4 bytes). A record covering both rights gives two entries.
- **Order.** Ascending by subject, then right bit.
- **Value.** H_4(`revdigest`, the entries concatenated), or four zero bytes when there are no entries.

### Network revocation (kind 8)

Removes a node from the network. Only the origination node revokes ([enroll.md](enroll.md)).

**Record (format 0x01, 81 bytes):**

| Size | Field |
|---:|---|
| 1 | format: 0x01 |
| 16 | revoked node id |
| 64 | the origination node's signature, domain `netrev`, over the format byte and the node id |

A decoder refuses a format byte other than 0x01 or a record that isn't exactly 81 bytes.

- **Valid** when the signature verifies under the origination key and the revoked node id isn't the origination node's (`Unauthorized`).
- **Permanent.** A record is never deleted, and a revoked node id stays revoked. Every credential for that key is void, and so is every credential that key issued, because a chain through it no longer verifies. There is one signer, and Ed25519 signatures are deterministic, so a node id has one record: every node that holds the same node ids holds the same records.
- **Effect.** A node refuses links from a revoked node (see [Connection](#connection) and [LinkHello](#linkhello-kind-9)), and refuses messages whose source it is (step 2 of [Receiving](#receiving)). When it accepts a record it didn't hold, it closes every link to a neighbor whose checked chain includes the revoked node, as a subject or an issuer: that chain no longer verifies ([Connection](#connection)). On a datagram link, closing it means dropping the neighbor's address bindings ([LinkHello](#linkhello-kind-9)); like any closed link, that can close the neighbor's branches ([Neighbors and links](#neighbors-and-links)).

**Spread.** A node that accepts a record it didn't hold sends it on to all its other neighbors. Each send is a new message from the sending node, with hop limit 1, `hops = 0`, priority 2, the data lifetime ([delivery.md](delivery.md) §2) and message id H_8(`netrevmsg`, record). Its dedup key is (origination node id, that id), so a node that already holds the record answers it as a duplicate.

**Digest.** A node's network revocation digest is H_4(`netrevdigest`, the revoked node ids in ascending order, concatenated), or four zero bytes when it holds none. Neighbors compare digests when a link comes up ([Connection](#connection)). On a mismatch, each side sends the other every record it holds.

**Storage.** A node keeps at most **256 records**, a protocol constant. It refuses records beyond that (`RevocationLimit`). Reaching the limit calls for re-rooting the network ([enroll.md](enroll.md)).

### LinkHello (kind 9)

The radio hop handshake. A node proves to its neighbors on a datagram medium which address is its own, and with which credentials. It is the datagram link's counterpart of the credential exchange in [Connection](#connection).

**Payload:**

| Size | Field |
|---:|---|
| 2 | the sender's address on the medium ([link.md](link.md)) |
| 2 | that interface's boot epoch |
| 1 | credential count: 0 for the origination node, at most 2 |
| 0, 70 or 172 | compact credential chain: each credential carries `[format 1][flags 1][serial 4][sig 64]` (70 bytes), omitting `chain[0].subject` (from `auth.public`) and `chain[last].issuer` (the network origination key); a 2-credential chain writes the intermediate network admin public key (32 bytes) once between the two compact credentials |
| 4 | its network revocation digest ([Network revocation](#network-revocation-kind-8)) |

- **Invalid:** a count above 2, or a payload length other than 9 (count 0), 79 (count 1) or 181 (count 2), or an unknown credential format or flag (`Malformed`). A 1-credential LinkHello is 198 bytes on air — one single LoRa frame.
- **Signing:** its source is the node it introduces.
- **Hop-local:** hop limit 1, `hops = 0`, priority 1, a fresh message id, and the hop-local lifetime of 60 s ([delivery.md](delivery.md) §2).
- **Only on datagram links.** Over a stream link it is refused at step 5 of [Receiving](#receiving) (`Malformed`).
- **Checks,** in [Receiving](#receiving):
  - its address and boot epoch must be those of the transfer it arrived in (step 7, `Unauthorized`). So a recorded hello binds only the address and epoch its node signed, wherever it is replayed;
  - its chain must check as in [Connection](#connection): it verifies to the network's origination key, its first subject key is the message's source public key, and no key in it is revoked (step 9, `Unauthorized`, or `Revoked` for a revoked key).
- **Binding.** A hello that passes binds its address, on that medium, to its source: the node id, its public key, its checked chain and the boot epoch. The binding replaces any earlier one for that address. A node has one address per interface, so it may be bound at several. Frames from a bound address are that neighbor's, by address alone ([Neighbors and links](#neighbors-and-links)). The epoch in a binding detects a restart (reset 2 below) and admits ordinary data only at the bound epoch. Data from any other epoch is ignored, and so is a hello from the bound node at such an epoch, a replay from before its restart, which binds nothing and isn't a restart. A hello from another node binds whatever its epoch, since epochs are each node's own counter: that address has moved to another device ([link.md](link.md), Earlier boot epochs). Frames from an address with no binding are ignored, apart from a LinkHello ([link.md](link.md)). A hello for the receiver's own address on that medium binds nothing and has none of a binding hello's effects (no link-up, no reset, no digest comparison): the receiver reports it as a collision ([link.md](link.md), Address collisions). The binding also gives the pair key for that neighbor's hop replies ([link.md](link.md), Pair key). A node may drop, for room, the binding of a neighbor it owes nothing and holds no branch for; its next hello restores it. Bindings needn't survive a restart of the node. An interface that stops and starts again while its node runs keeps them ([link.md](link.md), Stopping and starting an interface).
- **Liveness.** A binding is *up* or *down*; a hello that binds leaves it up. A datagram link to a neighbor is up while one of its addresses on that medium has a binding that is up.
  - **Down.** When the link layer gives up on the bound address as a receiver silent through its absent rounds ([link.md](link.md), Sending, "Giving up") for the third time in a row (`DOWN_AFTER = 3`), the binding goes down. Proof the neighbor hears this node (Up again below), or a LinkHello binding it, clears the count, so transient lost transfers between arrivals never put it down. What is owed to the neighbor stays owed and goes over another link that is up, or waits ([Custody](#custody)). The neighbor's branches stay: a bound address still reaches it ([Neighbors and links](#neighbors-and-links)). A receiver given up on only at the cap on rounds, while it was still answering, doesn't put the binding down. While a binding is down and custody work is owed to its peer with no other live link up, the link layer sends lightweight 17-byte pair-keyed `Probe` frames with exponential backoff up to Imax ([link.md](link.md), Probe and Pong).
  - **Up again** only on proof the neighbor hears this interface: a LinkHello from it that passes, or a frame from its address addressed to this interface, which is the first usable ACK or NACK from a pending receiver, a verified Reply for an outstanding transfer, a `Pong` echoing this interface's current boot epoch and outstanding `Probe` nonce, or a newly completed message at the bound epoch listing this interface's address ([link.md](link.md), Liveness). Any other frame from it (including an incoming `Probe`) is taken as usual but changes nothing, so a link heard only one way doesn't flap. A neighbor with nothing to send this node is revived promptly by `Probe`/`Pong` when work is owed, or by its next hello otherwise. The one exception is this node's own interface resuming after a stop ([link.md](link.md), Stopping and starting an interface): its kept bindings are all up at that start, with no give-up counted, and a neighbor that is gone is put down again by the give-ups that follow.
  - **Silence.** A binding from which no frame has been heard for 3*P* (three announce periods, [Routing](#routing)) is dropped, even if something is owed to the neighbor: that stays owed, and goes over another link or once the neighbor binds again. A fresh completed broadcast, an admitted Probe, or two-way evidence refreshes this timer ([link.md](link.md), Liveness). A neighbor that hears this node broadcasts at least its own announce on the medium every period ([Routing](#routing)), so 3*P* is three missed periods.
- **Link-up.** A LinkHello brings a link up only when it binds an address for the first time, puts a different node at an address, or rebinds an address from the same node at a new boot epoch (the cases of reset 2 below), or when it brings a down binding up again. A repeat hello from a bound node at the same epoch changes nothing but the hello's own checks below. Without a hello, the links of an interface's kept bindings come up when the interface resumes after a stop ([link.md](link.md), Stopping and starting an interface), as for a binding that comes up again.
- **Network revocations.** At each accepted hello, if its digest differs from the receiver's own, the receiver sends that neighbor every network revocation record it holds ([Network revocation](#network-revocation-kind-8)). A neighbor that hasn't bound the receiver yet ignores them; the receiver compares again at each of the neighbor's hellos, and the next comes soon, since binding the receiver resets the neighbor's timer (reset 2 below). Each side compares on the other's hellos, so both directions are repaired, as on QUIC.
- **No hop reply and no custody.** A LinkHello is never answered with a hop reply ([Custody](#custody)) and is owed to no neighbor. A lost one is made up by the next.
- **Delivery:** it goes to the receiver's bindings and is never delivered to an application.

**When it is sent.** A LinkHello is only ever broadcast: it lists no receiver, nothing acknowledges it, and nothing answers it ([link.md](link.md)). An interface also requests a signed LinkHello when its sequence counter rolls over to a new boot epoch. Each datagram interface times its periodic broadcasts with a Trickle timer (RFC 6206), with no suppression (redundancy constant *k* = ∞: every hello carries its own node's identity, so no neighbor's can stand in for it):

- **Intervals.** The interval *I* starts at **Imin** and doubles at the end of each interval, up to **Imax**. In each interval the node broadcasts its LinkHello once, at a time *t* chosen uniformly in [*I*/2, *I*).
- **Reset.** A reset starts a new interval at Imin, unless the current interval already is one at Imin. The node resets the timer when:
  1. the interface starts ([link.md](link.md), Stopping and starting an interface): afresh, with its new boot epoch, as after every restart of the node, or resuming after a stop, at the epoch it kept; and when its credential chain changes;
  2. it takes a LinkHello that binds an address for the first time, puts a different node at an address, or rebinds an address from the same node at a new boot epoch: that node may not have bound this one (it started after this node's last broadcast, or restarted and holds no bindings);
  3. its link layer gives up on a bound receiver of an acknowledged transfer, silent through its absent rounds ([link.md](link.md), Sending, "Giving up"): that receiver may not have bound this node, and ignores every frame from it until it has. What was owed to it stays owed ([Custody](#custody)); at the third such give-up in a row the binding also goes down (Liveness above).
- **Soon after a reset 1 or 2.** If the current interval's hello hasn't gone out yet, it is brought forward to a time drawn uniformly in [0, *W*) after the reset when *W* < Imin and that is sooner, with *A* the airtime of one full LoRa frame (a one-credential LinkHello is 198 B, one frame; 8*A* is about 10 s on SF9/125 kHz):
  - **Reset 1:** *W* = 8*A*. Otherwise a node that starts on a running medium would be heard only *I*/2 to *I* after it starts. The draw spreads the hellos of nodes that start together.
  - **Reset 2:** unless the newly bound node is currently a relay upstream of a group tree this node carries (its upstream toward a candidate root other than that node itself), *W* = 8*A* + (*k* − 1) × (Imin / 4), where *k* ≥ 1 is the number of bound neighbors on that interface (including the newly bound one). For *k* = 1 (a pair) *W* = 8*A*, even on a duty-limited medium; for *k* = 2 to 4 (a small group) *W* grows toward Imin; for *k* ≥ 5 (a dense router) *W* ≥ Imin, so dense nodes keep the full [Imin/2, Imin) spread and avoid collisions. Excluding multi-hop relay upstreams keeps a restarted relay's children from answering ahead of its upstream while still hastening direct candidate roots, partition fallback upstreams, and the restarted relay's own upstream.
  - **Reset 3** is not brought forward.

  In every case the hello is only moved, never added, so a node still sends at most one per interval and the duty rule below still holds.
- **Imin and Imax** are each node's configuration. Imin should keep the hellos of a timer held at Imin to a quarter of the interface's duty budget: Imin ≥ 4 × *A* / *d*, for a hello and the own announce that follows it ([Routing](#routing), Link-up) of airtime *A* on a medium limited to duty fraction *d* ([enroll.md](enroll.md) §4, Radio media), and at least 60 s. Imax is Imin doubled as often as stays within an hour. A hello with a one-credential chain is 198 B (one LoRa frame; two-credential is 297 B, two frames), and an announce one more: on SF9/125 kHz, sizing conservatively for a two-frame hello plus announce gives Imin of 60 s with no duty limit and ~26 min at 1% (17 min for exact 2.6 s airtime), and Imax 32 and 52 min.

Two nodes that missed each other's hellos hear each other's next ones, at the latest about Imax after both started, since an interval never grows past Imax. A node that joins a running medium sends its hello within 8*A* of starting, and each neighbor that takes it resets its timer (reset 2); on a pair (*k* = 1) or small group (*k* = 2–4) the neighbor answers within *W*, so with no loss a pair is bound both ways in about 14 s in the median (even at 1% duty) and a 3rd node joining a home node in about 27 s, while a dense mesh (*k* ≥ 5) answers in [Imin/2, Imin). A neighbor already in an interval at Imin whose hello has gone out, because something else reset it within the last Imin, answers only in its next interval, up to 3 Imin after the reset. A lost hello is made up only by the next interval's. Once every neighbor is bound, a node's hellos thin out to one per Imax.

## Age and lifetime

A message carries no clock reading. The source sets a **lifetime** (seconds, signed) and every node that holds the message adds the time it held it to the **age** (milliseconds, not signed), in the manner of BPv7's Bundle Age block. A message is **expired** once age ≥ lifetime × 1000. No node needs a wall clock, or a clock that agrees with anyone else's, to judge that.

- **At the source:** age 0. The lifetime is the source's choice within the rules of [delivery.md](delivery.md) §2, at most the protocol bound of **7 days** (604,800 s).
- **Holding time** is measured on the node's own monotonic clock, never on wall-clock time, from the moment the message was received (or originated) to the moment its bytes leave the node on a link. Time in custody storage, in the replay cache or queued for a link all counts. A node keeps, for each message it holds, its **local expiry**: its clock reading at receipt plus (lifetime × 1000 − age) ms. When it sends the message, it stamps age = lifetime × 1000 − (local expiry − now), with the remainder rounded down to whole milliseconds (so age is never under-counted by rounding), and capped at 2³² − 1.
- **Time on the wire** (a QUIC stream, a LoRa transfer) isn't counted by either end. It is small next to a lifetime. The receiver's dedup slack covers it (below).
- **Restarts.** A node can't know how long it was off (or suspended: a monotonic clock doesn't count suspend either). It persists its clock as a checkpoint and, after a restart, resumes from the last checkpoint. The time it was off, and the time between the last checkpoint and the power-off, count as zero: held messages, and every local expiry and dedup horizon, pause while the node is down. This never destroys a message because of a clock, and it can't make dedup lapse early on this node, because the dedup horizons pause with the messages. The cost is that a message held across a power-off outlives its lifetime by the downtime, as measured by everyone else: a node whose dedup state for it has lapsed meanwhile accepts and delivers it again as new. A node that checkpoints at a coarse granularity under-counts up to that granularity more per restart, so its dedup slack must exceed the granularity. A node that never stays up for one granularity resumes from the same checkpoint each time, and its clock stands still.
- **Integrity.** The age isn't signed, so a hop can lie about it. Under-reporting keeps a message alive longer than its source intended. Over-reporting expires it early (a hop could always drop it instead). The only protection is per-hop authentication: only an authenticated neighbor (mutual TLS on QUIC, a bound address on radio) can hand a node a message. On radio any holder of the medium key can also send under a bound address ([Known gaps](#known-gaps)). A neighbor that resets the age can replay a message to a node whose dedup state for it has lapsed, and the node accepts it as new. The lifetime bound limits how long a receiver keeps state, not how often a hostile neighbor can replay. Replay protection end to end is the application's (MLS rejects a replayed ciphertext).
- **Dedup horizon.** A receiver keeps a message key until the message's local expiry plus a slack ([delivery.md](delivery.md) §3). A later copy with a later local expiry extends it. The slack covers age that honest hops under-count (wire time, rounding, a checkpoint lost in a crash). The horizon is bounded by the lifetime bound plus the slack, and survives restarts on the same paused clock.

## Behaviour

### Receiving

A receiver checks a complete message in this order. The first failure decides the outcome, and a refused or deferred message changes no state.

1. **Decode** (`Malformed`). A decoded message whose key is recorded with the same contents (step 10) is a `Duplicate` at once, and skips the other steps: those contents were checked in full when first taken, and a duplicate changes no state beyond keeping the later local expiry, and only a copy whose lifetime is within step 4's bound extends it. So a copy of a message whose source or capability has been revoked since, or that has since expired, is answered `Duplicate`, not `Revoked` or `Expired`; either answer is final for the sender. Announces are never recorded (step 6), so this never applies to them. A copy with the same key and different contents goes through every step, and is a `Conflict` only once it has passed them.
2. **Source signature** ([Source signature](#source-signature)) (`Malformed`). A message whose source is revoked from the network ([Network revocation](#network-revocation-kind-8)) is refused (`Revoked`).
3. **Expired:** age ≥ lifetime × 1000 (`Expired`).
4. **Lifetime too long:** lifetime > 7 days, an Announce's > 1 day, or a hop-local control message's or seqno request's > 60 s ([delivery.md](delivery.md) §2) (`LifetimeTooLong`). The lifetime decides how long the receiver keeps dedup state, so a sender can't pin that state for longer than this. The 7-day bound is a protocol constant, not the local lifetime, so nodes may use different lifetimes. A node may set a lower maximum for kinds it keeps small, and refuses a message above it with `LifetimeTooLong`. Steps 3 and 4 read only the message: no step reads the receiver's clock, so a receiver whose clock is wrong refuses nothing for it. Step 8 reads no clock either: a capability has no expiry ([Capability](#capability-format-0x01-122-bytes)).
5. **Kind and destination type** ([Kinds](#kinds)) (`NotUnicast` or `Malformed`).
6. **Announces** skip steps 7, 8 and 10–12: after the payload and gateway-credential checks of [Announce](#announce-kind-3) (`Malformed`, `Unauthorized`, or `Revoked` at step 2), an Announce goes to the route table ([Routing](#routing)). It is never recorded in the dedup state, and on a stream link it is answered `Accepted` once the table has taken or ignored it, with no durable commit ([Routing](#routing), Carriage).
7. **Hop-local control speaks only for its sender.** For joins, prunes and revocation sync requests, the source must be the neighbor the message came from (`Unauthorized`). A LinkHello comes from an address it is about to bind, so instead its address and boot epoch must be those of the transfer it arrived in (`Unauthorized`).
8. **Authorization** ([Capabilities on the way](#capabilities-on-the-way)) (`Unauthorized`, `Revoked` or `UnknownCapRef`).
9. **Contents of the kind:**
   - the payload checks above;
   - a group or network revocation must decode and be valid (`Malformed`, `Unauthorized`), and fit (`RevocationLimit`);
   - a LinkHello's chain must check ([LinkHello](#linkhello-kind-9)) (`Unauthorized`, `Revoked`);
   - tree capacity for joins (`StateFull`, retryable);
   - group data for a group this node has neither a tree nor a member for is deferred (`NotOnTree`): the sender keeps it, because the tree may be rejoining.
10. **Duplicates.**
    - Same message key and the same contents: `Duplicate`. If the copy's local expiry is later, the receiver keeps the later one.
    - Same key with different contents: `Conflict`.
    - "Contents" means the source fields, or the kind and the record bytes for a network revocation or a revocation that isn't a sync request. (Announces never reach this step: step 6.)
11. **Room to take custody.** A relay takes unicast data only if its next hop can take it (`NoRoute`, `NextHopFull`, `HopLimit`, `TooLarge`). A seqno request needs no route ([Routing](#routing), Seqno requests). It takes group data if some branch can. Data, group or unicast, also needs room in the dedup state (`StateFull`, retryable): it is deferred while the state holds 262,144 keys or more, 16,384 or more of the data's source, or 32,768 or more for data taken from the neighbor that hands it over. Only data is deferred for these. Control, revocations and what the node itself sends are recorded whatever the state holds, and count toward the first two numbers.
12. **Record and act.** Record the message key until its local expiry plus the slack, then deliver or forward it. A group revocation's key is recorded only while its record is held ([Revoke](#revoke-kind-6), Storage).

The receiver keeps a message key until its local expiry plus the slack ([Age and lifetime](#age-and-lifetime)). Until then, any copy whose age honest hops counted is recognized as a duplicate.

### Forwarding

- **Hop limit.** A relay passes a message on only if `hops + 1 < hop limit`, and increments `hops` when it does. Group data past the limit is delivered locally but not forwarded. Unicast data past the limit is refused (`HopLimit`).
- **Age.** Every copy a node sends carries the age it has at that moment ([Age and lifetime](#age-and-lifetime)). A node doesn't send an expired message: it drops it (counted as expired) and the obligation ends. (A copy dispatched in the last millisecond of its life can arrive with age = lifetime and be refused as `Expired`.)
- **Unicast.** The relay sends it to the next hop of its route for the destination ([Routing](#routing)). There is no default route. It never sends it back to the neighbor it came from, over any link: routes that disagree are transient. With no route, or only that neighbor as next hop, the relay defers (`NoRoute`) and the previous hop keeps the message.
- **Group trees.** Each group has a bidirectional shared tree.
  - **Root.** The current root is the first candidate root that is this node or to which this node has a route ([Routing](#routing)). The upstream is that route's next hop. A node that is none of the candidates and has a route to none of them uses the lowest node id among the origins it has routes to and itself. The nodes of a partition hear the same announces, so once their tables agree they pick one root, and the group keeps working until the partition heals. A lost route is withdrawn at once ([Routing](#routing), Withdrawal), so the fallback starts about as fast as the withdrawal spreads, not after an announce lifetime.
  - **Joining.** A node joins toward the current root and is "on the tree" while it has a local member or a live branch.
  - **Refresh.** Branches are soft state: a node refreshes its join periodically (30 minutes by default), and a branch not refreshed within its expiry (90 minutes by default) closes.
  - **Aggregation.** A node that already joined within half a refresh period doesn't join upstream again for a new branch. A join from an existing branch (its refresh) never makes it join upstream: its own refresh covers that. A node that hasn't joined yet joins upstream on any join from below.
  - **Data.** Group data and revocations go to every live branch and to the upstream, except back to the neighbor they came from (over any link).
- **Reroute.** After routes change, a node joins through its new upstream and prunes the old one, then sends it the group's revocations and replays its replay cache for the group to it, oldest first, without what came from that neighbor or is already on its way there (as a new branch is caught up downward). The upstream is a neighbor, not a link: reaching the same neighbor over another link is no reroute.
- **Off the preferred root.** A node whose current root isn't the first candidate (a backup root's side, or a partition's fallback root) forwards as usual. When the partition heals, the upstream changes for some node on the path that leads to the preferred root's tree (the partition's root at least, whose upstream goes from none to a neighbor), and that node's reroute replay carries what was forwarded meanwhile across. It is best effort: the cache drops a copy when its message expires or, oldest first, past its byte quota, and a dropped copy isn't recovered this way.

### Routing

Routes come only from signed announces ([Announce](#announce-kind-3)). It is a distance-vector protocol with Babel's feasibility condition (RFC 8966 §3.5), so next hops never form a loop while routes change, with no hold-down. No route is configured, and no link (the inviter's included, [enroll.md](enroll.md) §6) is a route by itself.

**Metric.** A node gives each neighbor a **cost**, a whole number of at least 1, for the link that reaches it best (its own choice: a LoRa link may cost more than QUIC). The metric of a route through a neighbor is the metric that neighbor advertised plus its cost, saturating: a sum of `0xFFFFFFFF` or more is unreachable, the same as a withdrawal. Only neighbors with a link that is up ([Neighbors and links](#neighbors-and-links)) are considered. A neighbor with a link up is always a route to itself, at its cost, whether or not its announce has arrived. That direct route carries the sequence number of the node's stored announce for the neighbor, or 0 without one, and takes the place of the neighbor's own offer for itself.

**Timing.** The network has one announce period *P*, the same at every node, set by configuration (9,000 s by default). The budget rule below bounds it, and it is at least **120 s**, so that the shortest jittered period stays above the one-minute bound on passing announces on (Taking an announce, step 3).
- **Origination.** A node originates its announce when it starts, when its services or address change, and then again each time a delay drawn uniformly from [0.75*P*, *P*] has passed since its last one. Each is a fresh message with a fresh message id and lifetime 3*P*, at most 1 day, sent to every neighbor as Carriage below says.
- **Sequence number.** An origin keeps one sequence number, persisted, which never goes down, across restarts too. Periodic and changed announces carry the same number; it goes up by one only to answer a seqno request that wants more than it (Seqno requests below), as in Babel. So steady periods change no route.
- **Stored own announce.** The node keeps its newest own announce. Where the rules below send "its own announce", they mean that stored message, never a fresh origination, so a link that flaps can't flood the network.

**Table.** Per origin, a node keeps:
- the **stored announce:** the newest announce it has taken for that origin, by sequence number, then by later local expiry ([Age and lifetime](#age-and-lifetime)), whichever neighbor it came from. It is kept unchanged while no route is selected. A node sends it (passing on, regaining, link-up) only while its sequence number equals the selected route's, and otherwise waits for the next message; a withdrawal sends it whatever its number. So what a node advertises is always its selected route's sequence number with its own metric, as in Babel;
- one **offer** per neighbor: the sequence number and metric of the last announce for that origin from that neighbor, until that announce's local expiry;
- the **feasibility distance** FD, a sequence number and a metric, absent at first;
- the **selected** neighbor, if any.

The table is volatile, like the rest of a node's link state: a restarted node starts with none, and reaches its groups' roots by seqno request (When) before the next periods bring the rest. An announce identical to the stored one in everything but age, hops and metric needs no second signature check (step 2 of [Receiving](#receiving)); any other is verified.

**Taking an announce** from a neighbor:
1. Its offer from that neighbor is replaced by this announce's sequence number and metric, feasible or not. A metric of `0xFFFFFFFF` replaces it with a withdrawal.
2. If the message is newer than the stored announce, it becomes the stored one. The node selects again (below).
3. If the message is now the stored announce, isn't the last message the node passed on for the origin, and the node passed on none for the origin within the last minute, and the node now has a selected route for the origin with this message's sequence number, it passes the message on (Carriage below) with its own metric, after a delay on datagram interfaces (Carriage). The stored announce only moves forward, so each message is passed on at most once, and a node remembers only the last message it passed on per origin: a later copy of it, from any neighbor, only updates that neighbor's offer. And each origin's announces are passed on at most once a minute, however many messages it makes: a message over that bound updates the offer and the stored announce like any other, and is not passed on, though a later copy of it may be once the minute is over, while it is still the stored announce. Periodic announces are at least 0.75*P* apart, above a minute (Timing), and a target answers seqno requests at most once a minute; an answer that comes within a minute of the origin's last announce is not passed on, and a later request draws one that is. Withdrawals, regains and link-up sends resend the stored message and don't count.

**Feasible.** An offer (seq, metric) is feasible when FD is absent, or seq > FD.seq, or seq = FD.seq and metric < FD.metric. A withdrawal is never feasible. The direct route to a neighbor is always feasible.

**Selection.** Among the feasible offers of neighbors with a link up, the node selects the one with the highest sequence number, then the lowest metric through it (advertised plus cost), then the lower neighbor node id. Preferring the newer number lets a raised one (Seqno requests below) spread past every relay; numbers rise rarely, so it causes no flapping.
- An update from the selected neighbor always replaces its offer (step 1 above). If it is no longer feasible, that neighbor is no longer selectable, and the node selects among the rest.
- On every selection, FD becomes (seq, metric through the neighbor) of the selected route, the metric this node advertises, if seq is above FD.seq; if seq equals FD.seq and that metric is lower, FD takes it. FD never rises within a sequence number. The selected offer stays feasible, since its advertised metric is below the metric through it.
- FD lapses at the latest local expiry, plus the dedup slack ([delivery.md](delivery.md) §3), of the announces for that origin that this node sent with its own metric (passed on, regained or sent at link-up), and of the stored announce and the selected offer's announce at each selection that set or lowered FD: by then every offer made from what this node advertised has expired, even where honest hops under-counted its age, so no node can still route through it. After that any offer is feasible again. A selection sets no FD while neither the stored announce nor the selected offer's announce is unexpired: the node then has nothing it could advertise (an FD that exists stays until it lapses).
- **A restarted neighbor.** A node drops every offer from a neighbor when its stream link closes and no other link to it is up, or when a LinkHello puts a different node at its address or rebinds it at a new boot epoch. A neighbor that restarted has no table, and its old offers would otherwise let the two select each other. A neighbor whose interface only stopped and resumed kept its table and its epoch ([link.md](link.md), Stopping and starting an interface), so its hello is a repeat and nothing is dropped. A node this leaves with no route to any candidate root of a tree asks the neighbor for them at its link-up, when it has a route to the neighbor again, and each candidate root of a tree lost with the dropped offers is marked and asked for again, with backoff, until a route to it returns or an announce period has passed (Seqno requests, When).
- **Lost.** A route is lost when the selected neighbor's link goes down or closes, its offer expires, is withdrawn or turns infeasible, or it is revoked, and no other feasible offer remains.

**Withdrawal.** A node that loses a route it had passed on withdraws it, unless its stored announce has expired:
- On **stream links**, it sends its stored announce for that origin once, with metric `0xFFFFFFFF`, as Carriage below says.
- On **datagram links**, it packs up to 4 lost `(origin, seq)` entries into each signed hop-local `Withdraw` message (kind 10, `Dest::Neighbors`, hop limit 1, lifetime 60 s, priority 1) and broadcasts it unacknowledged on each datagram interface that has an up bound neighbor without an up stream link, so losing several routes behind one neighbor takes a single LoRa frame (and interfaces whose bound neighbors are all already reached over an up stream link spend no airtime). A neighbor taking a `Withdraw` batch retracts only the sender's existing unexpired offers whose sequence number is at most `seq` (never creating entries or raising sequence numbers).

A neighbor with both a stream link and a datagram link up receives every announce and withdrawal reliably and in order over the stream link, so a node ignores datagram `Announce` and `Withdraw` messages from any neighbor to which it currently has an up stream link; slower datagram traffic therefore cannot reorder behind the stream and clobber a fresher route. When the stream link drops, datagram announces and withdrawals from that neighbor are taken again at once.

A neighbor whose selected route that was loses its route in turn, unless it has a feasible alternative, and withdraws it the same way. Nodes downstream so learn of the loss without waiting out a lifetime. A node that withdrew a route and then selects one again (its neighbor's binding comes up again, or another offer turns feasible) sends its stored announce once, with its own metric, the same way.

**Carriage.** Announces aren't custody: a node owes no neighbor an announce and stores none durably. A lost one is made up by the next period.
- **Datagram links:** an announce is sent as an unacknowledged broadcast, like a LinkHello ([link.md](link.md)), once on each datagram interface that has at least one bound neighbor; the own announce that follows a LinkHello (Link-up) goes whether or not one is bound yet, since the hello is what binds them. It is never sent in an acknowledged transfer. A pass-on is held on each datagram interface for a delay drawn uniformly from [0, 8*A*], with *A* the announce's airtime on that interface (about 7 s for a 149-byte announce on SF9/125 kHz), so that neighbors passing on the same announce don't all transmit at once and collide at the neighbors they share. The message counts as passed on when the hold starts (step 3). When the delay ends, the node sends the stored announce with the metric of its route selected then, and only if it still has a selected route for the origin with that sequence number — suppressing the broadcast if the interface has at least one bound neighbor other than the origin and the selected next hop, and every such neighbor has already sent an unexpired non-withdrawn offer for that same announce message (or a higher sequence number) at a metric no worse than going through this node; so a cheaper copy taken during the hold is the one passed on, and redundant echoes in dense cliques are suppressed without suppressing periodic refreshes or dropping pass-ons for neighbors still binding. Holds are volatile: one lost to a restart is made up by the next period.
- **Stream links:** to each stream neighbor except the one the route is selected through (split horizon), as a hop request. A node keeps at most one unsent announce per (neighbor, origin), and a newer one replaces it. It sends a neighbor the next announce for an origin only once the neighbor has answered the previous one, or that hop has failed: each hop request travels on its own stream, so two in flight could arrive out of order, and an older advertisement taken after a withdrawal would leave the receiver a stale route. The unsent ones are dropped when the link goes down. The receiver answers `Accepted` once the table has taken or ignored the announce, including when the table is full; it never answers `Busy` to one.
- **On any link,** an unsent announce for an origin is replaced by a newer one for the same origin.
- **Hop limit.** A node passes an announce on only if `hops + 1 <` hop limit, and increments `hops` ([Forwarding](#forwarding)). This bounds how far an origin is known.
- **No control budget.** Announces don't count against the per-neighbor control budget (`ControlBudget`): each origin's announces are passed on at most once a minute (Taking an announce, step 3), and the cap bounds the origins.

**Link-up.**
- **Stream link,** at every connection: the node sends the neighbor its own announce, and the stored announce of every origin it has a selected route for, except routes selected through that neighbor, each with its own metric.
- **Datagram link,** right after each of its LinkHellos ([LinkHello](#linkhello-kind-9), "When it is sent"): the node broadcasts its own announce on that interface, and nothing else. A neighbor binds this node on one of its hellos, so the announce right behind it finds the binding in place. Sent instead at the binding, the first binder's announce would reach a neighbor that hasn't bound it yet, which drops it ([link.md](link.md), Unbound addresses); that neighbor would then have a direct route to this node but nothing to pass on for it until the next period. The rest of the table reaches the new neighbor with the next periods. Neighbors that already hold the message don't pass it on again (Taking an announce, step 3).

**Expiry.** An offer goes at the local expiry of the announce that made it. An origin's entry goes once its stored announce has expired and no offer and no FD remain. There is no other route timer.

**Cap.** A node keeps at most **1,024 origins** that aren't its neighbors, a protocol bound. An announce from a further origin is counted and ignored. A neighbor whose chain this node checked ([Neighbors and links](#neighbors-and-links)) always has an entry, outside the cap.

**Revocation.** When a node takes a network revocation, it drops the revoked node's entry and every offer from it, and selects again.

**Seqno requests** ([Seqno request](#seqno-request-kind-5)).
- **When.** A node sends one while it has no route to a target it holds an entry for (Table) and needs it: it holds unicast data owed toward the target, or it refused a send to the target for no route (app.md §4); it asks again while that need lasts, within the limits below. Originating a group message while this node is not a candidate root of that group and has no route to any of its candidate roots likewise asks for each candidate root, within the same limits, so sending into a cut-off group actively recovers its route without waiting for the next announce period. A refused send asks even for a target it holds no entry for (a node it has never heard announce, as after its own restart, when it missed a new node's first announce, or when its table is full): the request wants number 1 and goes to every neighbor with a link up, up to three times per target per period — an initial request and two retries spaced 2 minutes and 4 minutes after the previous ask (each gap capped at *P*), and no more until a period *P* after the first ask of that burst (Limits). That recovers a dropped radio request or unacknowledged broadcast reply within minutes while capping a contact that is gone to three floods per period however often the application retries. Data a relay owes was taken with a route, so a relay never asks for a target without an entry. It also sends one when it loses its route to a candidate root that was ahead of, or was, the current root of a group whose tree it is on, once per loss: a root that stays unreachable is not asked for again until a route to it comes and goes, so an offline preferred root doesn't spend the request limit. A root the limits below hold back at its loss is likewise not asked for until its route comes and goes again. The one exception to once per loss is a root lost because a neighbor restarted. A node marks each candidate root of a tree it is on to which it loses its route by dropping a neighbor's offers (A restarted neighbor), whether ahead of the tree's current root or behind it, and asks for a marked root again at its periodic sweep, with a request like any other for a target it holds an entry for (What): first 2 minutes after the mark, then after gaps of 4, 8, 16 and 32 minutes, and every 32 minutes from then on, each wait drawn uniformly from 0.5 to 1.5 times its gap and counted from the sweep that asked. The draw is required: the children of one relay mark at the same hello, and asking in the same instant, the relay's forwarding of one request collides with the root's answer to the other. The mark goes when a route to the root arrives, or one announce period after it was made, by when the root's periodic announce has gone round; that is about 7 requests. These requests stay within the limits below: one that falls within a minute of another request for the root, or past the per-period count, isn't sent, nor is one for a root the node holds no entry for any more or with no link up, and the next wait starts as if it had been. The marks are volatile: never persisted and gone at a restart, so a restarted node marks nothing for its own restart. A root lost any other way (a withdrawal, an expiry, an offer turned infeasible, a link or binding that went down, which loses the route before any hello drops the offers) is never marked. The scope is the point: a restart is rare, and the root's answer, one unacknowledged broadcast at each hop, is often missed in the traffic that follows it; asking again for every lost root was measured and rejected, because on a 20-node radio mesh at 20–30% frame loss each ordinary route loss set off more requests (false downs up 50–65%, collisions up 20–46%). And when a link comes up, a node on a tree with no route to any of its candidate roots (its current root fell back to one that isn't a candidate, as after a restart, when its table is empty, or when cut off) asks for each of its candidate roots, whether or not it holds an entry for it (Table): it knows a group's roots from the group, not from an announce, and a root it holds an entry for was asked for at its loss only over the links up then. So a child of a restarted relay, which lost its roots when it dropped the relay's offers (A restarted neighbor) and asked only its siblings, asks the relay once the relay's link is up for it again. A node that drops a tree (Prune), for whatever reason, while it has no route to any of the tree's candidate roots, as a restarted relay does when its cut-off children prune it, remembers that group's candidate roots and asks for them at each link-up in the same way, as it would have if it still held the tree. It forgets them, all of the group's together, when it gains a route to any one of them or holds the group's tree again: like a tree that reaches a later candidate (below), it then no longer asks for a preferred root that is merely offline. The remembered roots are volatile: they are never persisted and are gone at a restart. A tree that reaches a later candidate asks nothing at a link-up, so a preferred root that is merely offline doesn't spend the per-period limit at every flap. That request goes only to the neighbor whose link just came up, so each new link is asked once: a restarted node's first link is often to a child as cut off as itself, and the link toward the root comes up a little later. It is exempt from the one-per-minute limit per target below, for a root with an entry too, neither held back by an earlier request for the root nor holding a later one back, and counts toward the per-period limit. Only at a link coming up, so a root that never answers isn't asked for at every sweep. A stream link that drops and reconnects counts as coming up again, so a tree still cut off asks once more over it, redundantly when the last ask is still on its way. Never just because offers exist.
- **What.** The wanted sequence number is FD.seq + 1, or, if FD has lapsed, one above the highest sequence number among its offers and its stored announce for the target; 1 for a root it holds no entry for, which the target's own number always meets. A link-up request for a root wants the same number as any other request for it. The request goes to every neighbor with a link up that holds a usable offer for the target: one that isn't a withdrawal, feasible or not. If none does, it goes to every neighbor with a link up: a neighbor whose route went through this node made it no offer (split horizon), and may still have a path. A withdrawal comes from a neighbor with no route either, so requests sent along withdrawals could circle among such neighbors and never reach a path.
- **Forwarding.** If a node other than the target holds a selected route to the target whose next hop is not the neighbor the request came from, and its stored announce for the target is unexpired, carries the selected route's sequence number, and has a sequence number at least the wanted number, it answers locally instead of forwarding the request (Answer below). Otherwise, it passes the request on, within the hop limit (the request's own, but never above the node's configured one): to its selected neighbor for the target if it has one, otherwise to every neighbor with a link up, other than the one the request came from, that holds a usable offer for it, otherwise to every neighbor with a link up but that one. It never sends a request back to the neighbor it came from. With nowhere to send it, the request ends there. A copy it already took is a duplicate ([Receiving](#receiving), step 10), so a request crosses each node once. Forwarders keep no other state for it beyond the per-link local-answer rate limit below.
- **Answer.**
  - **Local cached answer (forwarder):** When a forwarder satisfies `stored.seq >= wanted` as above, it sends its stored announce with its own metric (extending FD expiry as for a pass-on or link-up): directly to the requester over a stream link, or as a held pass-on broadcast (`[0, 8*A]` delay, with overhearing suppression) on the datagram link the request arrived on, at most once a minute per `(target, datagram link)` (so concurrent askers on the same radio coalesce into one broadcast, while stream answers never throttle datagram links). Because the stored announce's message id is unchanged, neighbors that already hold it do not pass it on, avoiding a network-wide flood.
  - **Target answer:** When a request reaches the target itself, if the wanted number is above its own, it raises its sequence number by one; either way it originates a fresh announce, which floods the network like a period's (Taking an announce, step 3, with Selection preferring the newer number). That flood is the answer: every node, the requester included, gets an offer with a sequence number at least the wanted one.
- **Limits.** Apart from a link-up request for a root (When), a node sends at most one request per target per minute, and never a second while its last for that target hasn't expired; for a target it holds no entry for, a refused send's request is sent at most three times per period (initial, then after 2 minutes, then after 4 minutes, resetting a period after the first ask). All targets together, it sends at most a configured number of requests per period (16 by default). A target answers at most once a minute, so each recovery costs at most one network-wide flood per target per minute.

**Budget rule.** On a duty-limited medium a node sends, each period, about one announce per origin in the network, plus *R* more: the seqno requests it sends or forwards (including those for targets nobody announced: up to three per period per such target an application keeps sending to), its withdrawals and the announces it sends again on regaining a route, and one rebroadcast for each recovery anywhere in the network, since each target's answer is a fresh announce that floods the network like a period's. *R* is the operator's estimate for the network; in a steady network it is small next to *N*. It is not while a node is gone for good: every node that needs it may flood a seqno request for it each minute, up to its configured number per period, bounded per neighbor by the control budget. For all of it to take at most a quarter of a node's duty budget, the period must satisfy

*P* ≥ 4 × (*N* + *R*) × *A* / (0.75 × *d*)

with *N* the number of nodes in the whole network (across media: every origin reaches every interface within the hop limit), *A* the airtime of the longest of the network's announces and seqno requests (a seqno request is 159 bytes), and *d* the duty fraction of the interface's medium ([enroll.md](enroll.md) §4). The 0.75 is the shortest jittered period. With LinkHellos also held to a quarter (Imin, [LinkHello](#linkhello-kind-9)), control spends about half of each interface's duty.
- On SF9/125 kHz a 149-byte announce takes about 0.90 s and a seqno request about 0.94 s, so at 1% duty *P* must be at least about 500 s per node. The default 9,000 s fits about 18 nodes with *R* small. Lifetimes are at most 1 day, so *P* is at most 8 hours, which caps a LoRa network at 1% duty at about **57 nodes**. A 233-byte announce takes about 1.3 s, which brings those to about 13 and 40.
- QUIC-only or duty-free networks set *P* lower.

### Neighbors and links

A neighbor is a node, known by its authenticated node id. On QUIC, the TLS handshake proves the node id ([Connection](#connection)). On a datagram link, the node's LinkHello does: it binds the node's address to its node id, and frames from that address are then the neighbor's ([LinkHello](#linkhello-kind-9)). No configured binding makes a radio neighbor.

**Who may be a neighbor:** any node that presents a valid credential chain to the network's origination key and isn't revoked ([enroll.md](enroll.md)): in the credential exchange on QUIC ([Connection](#connection)), in its LinkHello on a datagram link. The medium's link key only lets a node's frames be heard on that medium ([link.md](link.md)); holding it doesn't make a node a neighbor. No node keeps a list of the network's members. Configured peers only say where to connect.

A neighbor reachable over several links (QUIC on two interfaces, QUIC and LoRa) is one neighbor:

- everything a node keeps about it is the neighbor's, on whichever link it was learned: tree branches and the upstream, what it is owed (custody), the capabilities it acknowledged, the messages it refused for good, and its rate and control budgets;
- a message goes to it at most once at a time, over one link. Which link is the sender's choice and may change between attempts; what was queued for it over a link that is no longer the choice is sent over the new one. While no link to it is up, the message stays queued for the neighbor.
- a neighbor's branch closes only by a prune, soft-state expiry or a revocation, or when no link reaches it any more; losing one of several links closes nothing. A QUIC link reaches its neighbor while it is up. A datagram link reaches its neighbor while one of the neighbor's addresses on that medium is bound, up or down ([LinkHello](#linkhello-kind-9), Liveness): a binding that is down only stops sending, and what is owed to the branch waits for it to come up again. Only unbinding (silence or a revocation) ends that reach. An interface that stops ends none by stopping: the neighbors it had bound keep their branches until it starts again ([link.md](link.md), Stopping and starting an interface). While it is stopped its bindings reach no one, so a neighbor whose other links all go down in that time loses its branches as any unreachable neighbor does.
- losing every link to a neighbor (down, unbound, or on an interface that stopped, [link.md](link.md), Stopping and starting an interface) leaves what is owed to it owed ([Custody](#custody)): it goes once a link to the neighbor is up again, or until it expires.

**A link is up** while a QUIC connection to the neighbor has passed the credential exchange ([Connection](#connection)), or while one of its datagram bindings is up ([LinkHello](#linkhello-kind-9), Liveness). Routes go only through neighbors with a link up ([Routing](#routing)).

### Capabilities on the way

Nodes run one policy, **CachedRef**:

- **Group data** carries the publisher's full capability to a neighbor that hasn't yet acknowledged one, and its reference to a neighbor that has. A neighbor has acknowledged a capability once it replied `Accepted` to a message carrying it in full. The acknowledgement belongs to the neighbor, whichever link carried it.
- **The rule is the same on every link,** stream or datagram. On a datagram link the neighbor's reply is the transfer's Reply frame ([link.md](link.md), Replies). Its tag binds the two nodes' pair key and the exact transmitted message, so only the neighbor itself can acknowledge a capability or refuse a reference, for the transfer the Reply names ([Known gaps](#known-gaps)).
- **Joins** may likewise carry a reference instead of the full capability, under the same rule.
- **A message to several neighbors at once** (one datagram transfer that lists several receivers) carries one encoding for all of them: the reference if every one of them has acknowledged the capability, the full capability otherwise. The encoding is chosen when the message is queued for them.
- **Acknowledgements are kept** across a restart of either node, like the cache they describe: a neighbor heard at a new boot epoch still gets references. A node forgets them:
  - all of a neighbor's, when that neighbor refuses a reference (`UnknownCapRef`): it may have lost its whole cache;
  - all of a neighbor's, when it has no link to that neighbor any more (at its start, or when an interface is removed);
  - a capability's, when the node no longer holds that capability itself;
  - any, to bound what it keeps: the neighbor then gets that capability in full once more.
- **A stale reference.** A neighbor can lose a cached capability without its sender noticing: the cache is bounded, a revocation sweeps what it voids, and a state reset empties it. The next reference to it is refused with `UnknownCapRef`, and the sender resends that message in full. On a datagram link the refusal comes in the Reply, after the whole transfer: a stale reference costs the airtime of the refused transfer and its Reply, for that message and for each one already queued for that neighbor by reference. The messages after the full resend is accepted carry the reference again.
- **Every node checks data:**
  - the capability or the cached one the reference names must be for this group, held by the signed source, for the publish right, and validly signed by the admin (`Unauthorized`);
  - no stored revocation may cover it (`Revoked`);
  - a reference the node doesn't hold is refused with `UnknownCapRef`, which the sender recovers from by resending with the full capability;
  - a reference is checked as the capability it names: one to a revoked capability is refused with `Revoked`, or with `UnknownCapRef` once the node has dropped that capability from its cache, and the full resend is then refused with `Revoked`.
- **Joins** carry and need a subscribe capability. On a member join its holder must be the source; on a router join, any member below ([Subscribe](#subscribe-kind-2)).

### Custody

A node owes each branch (a neighbor) the messages it accepted for it, over whichever link reaches that neighbor, until one of these happens:
- the branch accepts the message;
- the branch refuses it for good;
- the message expires;
- the branch is closed by a prune, soft-state expiry or a revocation. Losing every link to the neighbor ends nothing ([Neighbors and links](#neighbors-and-links));
- its source is revoked from the network, or the publish capability it carries is revoked, which the node checks again each time it offers the message again.

How a hop's outcome comes back depends on the link:

- **Stream links (QUIC):** a reply per message ([below](#stream-links-hop-requests-and-replies)).
  - **Accepted** is sent by the receiver of the hop (the neighbor the message was sent to), to the neighbor that sent it, only after the receiver has committed the message durably. An announce, which is never custody, is the exception ([Routing](#routing), Carriage): it is answered once the table has taken or ignored it, and a refusal of one is recorded nowhere. It completes that one hop. It is not an end-to-end signal: a source learns only that its first hop accepted.
  - **Rejected** is permanent. The sender records it and never offers that message to that neighbor again, by any path or link.
  - **Busy** is retryable. The sender keeps the message and retries until it expires.
- **Datagram links:** a reply per acknowledged transfer, in a Reply frame ([link.md](link.md), Reply). It has the same outcomes, with the same meanings, as on a stream link: Accepted, Rejected with its refusal code, or Busy with its deferral code, with no detail string.
  - **Who replies.** Each receiver the transfer lists sends its own reply when its step for the message is done ([link.md](link.md), Replies, "Sending": in its feedback slot, or once after its ACK): Accepted only once the message is committed durably, as above. A message owed to a neighbor goes in a transfer that lists it; an unacknowledged broadcast gets no reply and completes no custody.
  - **The ACK is not the reply.** Link-layer reassembly (an ACK in [link.md](link.md)) means only that the neighbor holds the bytes, never that it accepted them.
  - **No reply.** The sender takes a receiver's reply while the transfer is in flight to it, and for its **reply wait** after that receiver's ACK. The reply wait is the sender's own configuration. It should cover the receiver's commit and the reply's wait for the medium. With no reply by then, the hop is lost, as when a stream link fails before its reply: the message stays owed, and the sender offers it again over whichever link reaches the neighbor. A receiver that had accepted it answers the repeat as a duplicate, with Accepted, so a wait that is too short costs a repeat, never a message.
  - **Given up.** A receiver the link layer gives up on ([link.md](link.md), Sending, "Giving up") is a lost hop too: the message stays owed and is offered again, as after a missing reply. If the receiver was silent through its absent rounds for the second time in a row, its binding goes down ([LinkHello](#linkhello-kind-9), Liveness): the message goes over another link to the neighbor that is up, or waits until one is. After a single silent give-up the binding stays up and the message is offered again over it.
  - A [LinkHello](#linkhello-kind-9) or an [Announce](#announce-kind-3), each sent as a broadcast, gets no reply.

### Replay window

Each node keeps a copy of the group data it forwards, in the order it forwarded it. The copies are bounded by the node's replay quota, a node's own configuration, and evicted oldest first, or when the message expires. Group revocations aren't kept here: they are resent from the node's revocation records. The window is replayed, oldest first, without what came from that neighbor or is already on its way to it, and without copies whose source or publish capability has been revoked since ([Custody](#custody)):
- **to a branch that missed messages:** from the first copy it missed, once the neighbor is heard again or has room;
- **to a new branch,** or one restored after its soft state lapsed: the whole window;
- **upward after a reroute:** the whole window, to the new upstream (see Reroute, under [Forwarding](#forwarding)).

## Stream links: hop requests and replies

### Connection

- **Transport:** QUIC (RFC 9000) with TLS 1.3. The ALPN is `msg-node/1`.
- **Key exchange:** only the post-quantum hybrid `X25519MLKEM768` (`0x11EC`, RFC 10024), on this and every other ALPN (`msg-blob/1`, `msg-admin/1`, `msg-enroll/1`). A peer that doesn't offer it fails the handshake; there is no classical fallback. Recorded traffic therefore stays secret if X25519 is later broken. Authentication is still Ed25519 (Certificates, below), so the hybrid doesn't protect against an attacker who can forge Ed25519 signatures at the time of the handshake.
- **Certificates:** each side presents a self-signed certificate whose key is its node's Ed25519 key. Only Ed25519 signatures are accepted. Both sides must present one. Each side takes the peer's node id from the certificate key ([Identifiers](#identifiers)).
- **Credentials.** Right after the handshake, before anything else, the client opens the first bidirectional stream:
  1. The client writes its chain and its network revocation digest: a credential count (1 byte; 0 for the origination node, at most 2), the credentials (134 bytes each, its own first), then the digest (4 bytes).
  2. The server checks the chain ([enroll.md](enroll.md)), then writes its own the same way and finishes the stream.
  3. The client checks the server's chain.

  A chain is accepted when it verifies to the network's origination key, its first subject key is the key the peer proved in TLS, and no key in it is revoked. A peer whose chain fails, or that sends anything first, is disconnected. A copied chain is useless without the private key TLS proved. A node may cache a neighbor's checked chain until a revocation touches it. If the digests differ, both sides then exchange their network revocation records ([Network revocation](#network-revocation-kind-8)).
- **Dialing.** A node dials every peer it is configured with, so a roaming node reaches nodes that have never heard of it, its inviter, and the gateways it chose ([enroll.md](enroll.md) §6). A node also accepts connections from any node. A link dialed or accepted is not a route by itself ([Routing](#routing)).
- **A link is configured on one side.** A node refuses an inbound connection from a peer it is configured to dial, and logs that the link is configured on both sides. Such a link never comes up.
- **Admission is bounded.** A node limits how many connections may be in the handshake and credential exchange at once, how long the two may take together, and how fast new ones are accepted from one source: an IPv4 address, an IPv6 /64, or a link-local IPv6 address. Hosts behind one NAT or on one IPv6 LAN share a source, so many of them dialing one node in the same minute (a gateway that restarted) can be refused, and a refused gateway waits out its period ([enroll.md](enroll.md) §6). Its receive windows hold only a few whole requests per connection, it bounds the streams a peer may have open at once, and it takes no QUIC datagrams, so a peer not yet admitted can make it buffer little. The limits are its own configuration.
- **Liveness.** Only the dialing side sends keep-alives: the other side's acknowledgements keep the connection live in both directions. The keep-alive interval and the idle timeout are each node's own configuration (by default 2 s and 8 s); the listener's idle timeout must be longer than the dialer's keep-alive interval.

### Hop requests and replies

After the credentials, a stream link carries one message per bidirectional stream. The sender writes a request and finishes the stream. The receiver writes one reply. Finishing a stream means nothing by itself.

**Request:**

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | `0x01` |
| 1 | 1 | request version, `0x01` |
| 2 | 8 | the message's id |
| 10 | 4 | message length, at most 65,536 |
| 14 | *n* | the message |

A receiver answers a request version it doesn't implement with **Rejected / Unsupported**, not silence.

**Reply:**

| Type | Bytes |
|---|---|
| Accepted | `0x02` · message id (8) |
| Rejected | `0x03` · message id (8) · refusal code (1) · detail length (2) · detail, UTF-8, at most 32 bytes |
| Busy | `0x04` · message id (8) · deferral code (1) |

A code the sender doesn't know is a compatibility failure, never a guess.

A `Duplicate` (step 10 of [Receiving](#receiving)) is answered with Accepted, on stream and datagram links alike: the receiver already holds the message.

**Refusal codes** (Rejected, permanent):

| Code | Name | Meaning |
|---:|---|---|
| 1 | Malformed | Undecodable, or the source signature doesn't verify. |
| 2 | Unauthorized | Missing or invalid capability, hop-local control that isn't from its sender, a gateway Announce lacking a valid `MAY_GATEWAY` credential (or received before joining a network), or a LinkHello whose address, epoch or chain doesn't check (counted only: a LinkHello gets no reply). |
| 3 | Revoked | The capability is revoked, or the source, or a key in a LinkHello's chain, is revoked from the network. |
| 4 | Expired | Its age reached its lifetime. |
| 5 | LifetimeTooLong | A lifetime beyond the 7-day bound, or beyond what the receiver takes for this kind. |
| 6 | Conflict | Another message holds this message key. |
| 7 | HopLimit | |
| 8 | RevocationLimit | It would revoke more than 256 subjects in one group, or hold more than 256 network revocations. |
| 9 | TooLarge | Larger than the receiver or its next link takes. |
| 10 | NotUnicast | A kind other than data or a seqno request addressed to a node. |
| 11 | Unsupported | A request version or type the receiver doesn't implement. |
| 12 | UnknownCapRef | A reference to a capability the receiver doesn't hold. Resend with the full capability. |

**Deferral codes** (Busy, retryable):

| Code | Name | Meaning |
|---:|---|---|
| 1 | NotOnTree | No tree for the group here, yet or any more. |
| 2 | StateFull | Tree capacity is full, or the dedup state has no room for more data. |
| 3 | NoRoute | |
| 4 | NextHopFull | The next hop's queue is over quota. |
| 5 | InboxFull | The application's inbox is full. |
| 6 | RateLimited | Over a per-neighbor rate. |
| 7 | ControlBudget | Over the per-neighbor control budget. |
| 8 | (unassigned) | Not used. |
| 9 | StorageLow | The receiver is low on storage: it keeps a reserve, so a commit never meets a full disk. |

## Known gaps

- **Capabilities don't expire.** Neither a capability nor a revocation carries a time, and no node needs a wall clock. Revocation is the only way a capability ends, so a group that wants a time limit has to revoke.
- **Unsigned age.** An authenticated neighbor that resets a message's age can replay it once the receiver's dedup state has lapsed ([Age and lifetime](#age-and-lifetime)).
- **Size on LoRa.** With `net` v5's `CompactRef` (92 B header omitting `src`, `dest`, and `auth.public`), compact `LinkHello` chains (195 B), and MLS header compression (−43 B on group chat envelopes), steady-state chat Acks (~217 B) and short chat texts (up to 13 characters, 222–233 B) fit in **one single 233-byte LoRa frame** (2-character texts fit up to 6 multicast receivers in 1 frame); longer texts (e.g. 32 characters at 252 B) and first-contact full-capability messages (384–414 B) take two frames.
- **Unsigned metric.** An announce's metric isn't signed ([Source signature](#source-signature)), so a neighbor can advertise any metric and draw routes through itself, as in any distance-vector protocol. An admitted node that does so can be revoked.
- **Withdraw trust model.** `Kind::Withdraw` is signed by the neighbor `from` (`m.src == from`), only retracts `from`'s own previously offered route for each listed `origin` whose offered sequence number is `<= seq`, never creates route-table entries, and never raises `Offer::seq` (so a neighbor cannot poison `wanted_seq()` or fill the table). A withdrawal is deduplicated in `seen` for its 60 s lifetime so replaying it after a regain at the same sequence number is ignored. After that entry expires a replay is taken again (Replayed frames below).
- **Unsigned candidate roots.** A join's candidate roots aren't signed ([Subscribe](#subscribe-kind-2)), and a relay keeps the ones the first join for a group brought it, even for members that subscribe on it later. So an admitted node that is first to join a group at a relay sets that relay's roots for the group, and can split or cut off the relay, its members and the subtree below it, as with the unsigned metric. It needs only some member's subscribe capability, which a router join may carry and which travels in the clear. The insider risk is accepted: the list is bounded at 4 roots, and the node can be revoked.
- **Seqno requests for unknown targets.** A forwarder passes a request for a target it holds no entry for to every neighbor with a link up ([Routing](#routing), Seqno requests), so any node can make each request a flood, bounded by the hop limit clamp, dedup and the per-neighbor control budget. They can't be dropped: a node asks for a candidate root, or for a destination it refused a send to, before any neighbor has told it of them, as after a restart. The asker's own limits bound each such target to one request per period (a refused send's) or one per new link (a root's). Link-up requests for roots count against the same per-period number as every other request ([Routing](#routing), Seqno requests, Limits), so a neighbor whose joins named made-up roots can use that number up at each link-up. Until the period ends the node sends no request for a route it has lost, and recovers it from the next periodic announce.
- **No shares of shared state.** Made-up origins (below) can fill the route table cap, and an honest origin whose entry lapses can't get one back while it is full. One group's traffic can take relay state that every group shares: the tree limit and the replay window. Neither has a share per neighbor or per group. The dedup state does bound data per source and per neighbor ([Receiving](#receiving), step 11), with three limits:
  - **Revocations held count toward the 262,144.** A node keeps a dedup entry for each revocation record it holds: up to two per subject, 256 subjects per group, on each tree it carries. A neighbor that administers the groups on its own branches (512 at the default limit) can so fill the dedup table with records it issued. Data from every neighbor is then deferred for as long as they keep the records in place.
  - **The per-neighbor count isn't kept across a restart**, while the keys are. A neighbor gets its share again each time the receiver restarts, and once the state holds 262,144 keys, data from every neighbor is deferred until keys lapse.
  - **One neighbor's share is also a node's ceiling behind a single upstream.** A node whose only link is its gateway takes at most 32,768 data messages per dedup lifetime through it: about 91 a minute at the default 6 h lifetime, fewer with a longer one.
- **Admission slots can be held by strangers.** The bound on connections in the handshake and credential exchange ([Connection](#connection), Admission is bounded) bounds how many, not whose. Address validation proves a source can receive packets, and any Ed25519 key completes the TLS handshake, because a node accepts a connection from any node and proof of membership comes afterwards, on the first stream. So sources that each open a connection and leave it half-open until the budget runs out can hold every slot, and what they stop is new links, reconnects, and new media blob connections, since each dial takes a slot. At the reference defaults (32 slots, one 5 s budget, 120 new connections a minute per source) that takes a handful of real addresses spending packets every second. Nothing a node can see before admission tells those connections from honest ones, so no rule inside the protocol closes it; the operator's choices are what limit exposure (docs/home-node-quickstart.md).
- **Made-up gateways (closed).** Gateway announces (`addr` present) now require either the network's origination key (0-byte credential) or a 70-byte compact depth-1 `MAY_GATEWAY` credential issued by the origination node ([Announce](#announce-kind-3)). Uncredentialed or made-up origins can no longer advertise a gateway address, trigger DNS lookups, receive QUIC dials or client credentials, or consume gateway slots; revoking a `MAY_GATEWAY` node via `NetRevoke` immediately stops its gateway announces from being accepted or dialed. Made-up origins announcing *without* an address (`family == 0`) remain bounded by the route-table cap (1,024 origins; One key per radio medium, below).
- **Gateway slots (closed for uncredentialed origins).** Only the origination node and unrevoked `MAY_GATEWAY` credential holders can advertise a gateway address and occupy gateway slots. An authorized gateway whose dial fails is deselected and skipped as in [enroll.md](enroll.md) §6, and unadmitted choices leave no link or peer state behind once deselected.
- **Unauthenticated services.** `Resolve` returns the nearest origin whose announce lists a service ([app.md](app.md) §4), and any origin, made-up ones included, can list any service. Applications authenticate the resolved node end to end.
- **Inbound peers are kept.** A node records each admitted node that connects to it as a peer, so the link and what is owed over it survive a restart, and never removes the record. So every credential holder that reaches a node adds a row there for good.
- **Overloaded fields.** `priority` on a revocation message is also the sync flag. Priority isn't signed, so the flag is protected only per hop by the link.
- **One key per radio medium.** The medium's link key tells its holders from outsiders, not from each other, and a revoked node holds it until it is replaced ([enroll.md](enroll.md) §5). A holder can't become a neighbor (its LinkHello must carry a valid chain) or forge a hop reply or Pong (that takes the pair key). But it can send frames under a bound neighbor's address. Every message on a datagram link is signed and judged by its source as usual. No chain is checked on a message's source, only on a neighbor, so a holder can also sign messages under keys it makes up: such made-up origins can send only what needs no capability: unicast data, seqno requests (within each forwarder's limits) and announces. Receivers bound live unicast inbox usage per authenticated ingress neighbor as well as per source ([app.md](app.md) §5), so one neighbor using made-up origins cannot fill an offline application's inbox. Their announces fill route tables up to the cap of 1,024 origins, for at most the 1-day announce lifetime; a node's checked neighbors keep their entries ([Routing](#routing), Cap). However many announces one origin makes, each node passes on at most one a minute ([Routing](#routing), Taking an announce). An admitted node can do the same over any link, until it is revoked. Unsigned fields (age, priority, the router-join flag, an announce's metric) are taken on the medium key alone.
  - **Address takeover.** An admitted node can sign a LinkHello with another node's address and so rebind it at every receiver that hears it, until it is revoked. The node whose address it is reports the collision if it hears the hello ([link.md](link.md), Address collisions).
- **Replayed frames.** A receiver remembers the exact transfer sequences of the messages it verified (newly accepted or duplicate) for a peer's radio address and boot epoch, and the last 1,024 signed LinkHello IDs for each remembered binding. This history is local and volatile. A receiver can accept a previously unheard signed hello once, and a holder of the medium key can choose a different outer transfer sequence. With a new sequence it can re-frame a neighbor's own announce, which is accepted again and refreshes that binding's silence timer. Without the key, a recorded frame of a neighbor's own announce does the same once, at a receiver that never recorded its sequence (it missed the broadcast, or restarted since). The binding still goes down after three silent give-ups, so nothing is sent to a neighbor that is gone. Pair-keyed Replies and nonce-matched Pongs still require the peer's key. [Radio replay and binding rules](link.md#earlier-boot-epochs-and-replay-window).
  - **Replayed Withdraw and Prune.** A message ID is a hash of the sender's counter, so a signed hop-local message carries no proof of its order relative to the receiver's current state. Once the dedup entry of a neighbor's Withdraw or Prune has expired (its 60-second lifetime plus the expiry slack, [Receiving](#receiving)), a holder of the medium key can send the same signed bytes in a new frame under that neighbor's bound address, with a new transfer sequence. Without the key, the recorded frame itself can still be replayed to a receiver that never accepted its transfer sequence: one that missed the broadcast, or restarted since. A replayed Withdraw retracts the neighbor's unexpired offer for each origin it lists while that offer's sequence number is at most the listed one. The offer returns with the neighbor's next announce for that origin, normally within one announce period. Periodic announces keep the same number ([Routing](#routing), Timing), so the same Withdraw can be replayed after each return until the origin's number rises above the listed one. A replayed Prune closes the neighbor's branch, and with it a tree that has no other branch or local member, until the neighbor's next join refresh. The other hop-local kinds can be replayed the same way. Closing this takes a signed per-neighbor counter in hop-local messages. That is a wire change, and receivers check message lengths exactly, so it needs a versioning plan first.

## Test vectors

[`crates/mesh-core/tests/vectors.txt`](../crates/mesh-core/tests/vectors.txt) holds one entry per line, `<kind> <name> <hex>`, each after a `#` comment saying what it holds. Kinds:

| Kind | Holds |
|---|---|
| `version` | the format version |
| `seed`, `public`, `node-id` | an Ed25519 seed, its public key and node id (alice, bob, carol, dave). Alice administers the group and is the origination node of the network: bob is a standard node she added, carol a network admin, dave a standard node carol added |
| `group-tag` | the tag of alice's group, nonce 7 |
| `capability`, `cap-ref` | capabilities (format 0x01) and a reference |
| `revocation` | revocations, with valid admin signatures |
| `rev-digest` | the digest of a node holding both revocations |
| `credential` | credentials ([enroll.md](enroll.md) §2), with valid issuer signatures (domain `cred`) |
| `chain` | chains in alice's network, valid for the subject the name begins with; each is refused once any key in it is revoked |
| `net-revocation` | network revocation records, valid in alice's network (domain `netrev`) |
| `netrev-digest` | the network revocation digest of a node holding both records |
| `message` | valid messages. Decoding and re-encoding gives the same bytes. The comment summarizes the fields: source and destination by their first 4 bytes, the public key and signature left out. The source signature, the capability, the revocation and the network revocation record inside each verify. `data-unicast-relayed` and `data-group-reference` carry a non-zero age under the same signature as their age-0 originals, and `announce-relayed` a non-zero age, hops and metric under the same signature as its original. |
| `bad-message` | must be refused by the decoder |
| `bad-source` | decodes, but must fail the source-signature check |
| `bad-revocation` | must be refused when decoded as a revocation |
| `bad-chain` | must be refused when checked as the chain of the subject the name begins with, in alice's network, by a node holding no network revocation |
| `bad-net-revocation` | must be refused when decoded, or checked as a record in alice's network, by a node holding no network revocation |
| `link-hello` | valid LinkHellos, from the subject the name begins with: each passes the checks of [LinkHello](#linkhello-kind-9) when it arrives in a transfer from address `0002` at boot epoch 7, in alice's network |
| `bad-link-hello` | decodes, but must be refused when checked as a LinkHello arriving in a transfer from address `0002` at boot epoch 7, in alice's network, by a node holding no network revocation; the comment ends with the refusal |
| `bad-gateway-announce` | decodes as a `NetMessage`, but must be refused when checked as a gateway Announce in alice's network (by a node holding no network revocation, except revoked-origin cases); the comment ends with the refusal |

All signatures in the file are real Ed25519 under the listed seeds. Ed25519 is deterministic, so an implementation can regenerate them exactly.
