# Enrollment and credentials

Who may be on a network, and how a node joins one. A network is run by whoever holds its origination key. Every other node carries a credential chain back to that key. Any node can check a chain with no lookup, so a node can link anywhere in the network ([net.md](net.md), Connection; LinkHello on radio). Group membership is separate: capabilities signed by each group's admin decide it ([net.md](net.md), Capability; [mls.md](mls.md)).

"Must", "should" and "may" are used in their usual specification sense. Integers are big-endian. Signatures are Ed25519, verified strictly ([net.md](net.md), Conventions).

## 1. Roles

| Role | Can | Chain |
|---|---|---|
| **Origination node** | create network admins and gateways; add standard nodes; advertise a public gateway address; revoke ([net.md](net.md), Network revocation) | none: its public key is the network's anchor |
| **Network admin** | add standard nodes (`flags = 0`) | one credential, from the origination node, with *may add* |
| **Gateway** | advertise a public QUIC gateway address in its `Announce` ([net.md](net.md), Announce) | none (if the origination node), or one credential from the origination node with *may gateway* (combinable with *may add*) |
| **Standard node** | nothing beyond taking part | two credentials: its own from a network admin, then the network admin's; or one, if the origination node issued it |

Only the origination node creates network admins and gateways (any non-zero credential flags), so a chain is at most two credentials. Only the origination node revokes: whoever polices the network runs it. Whether a node relays traffic is its own configuration, not a role.

**The network** is identified by its origination public key. Every node receives it when it joins (§4). A network begins when its operator sets up a node as the origination node: that node's own key becomes the origination key, and it holds no chain. An origination node never enrolls in another network.

## 2. Credential

134 bytes at format 0x01:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | format: 0x01 ([net.md](net.md), Format versions under Conventions) |
| 1 | 32 | subject public key |
| 33 | 1 | flags: bit 0 (`0x01`) *may add*, bit 1 (`0x02`) *may gateway*; other bits 0 |
| 34 | 32 | issuer public key |
| 66 | 4 | serial, chosen by the issuer, unique among its credentials. It identifies the credential for the issuer's records; no check reads it |
| 70 | 64 | issuer signature, domain `cred`, over bytes 0–69 |

**Checking a chain.** A chain lists credentials from the node's own to the one nearest the anchor. It is valid when:
1. each signature verifies under its issuer key;
2. each credential's issuer key is the next credential's subject key, and the last one's issuer key is the origination key;
3. a credential issued by a network admin has no flags set (`flags = 0`), and the network admin's credential has *may add* and was issued by the origination node (only the origination node may set *may add*, *may gateway*, or both);
4. the chain has at most 2 credentials;
5. no subject or issuer key in it belongs to a node revoked from the network.

## 3. Invitation

An issuer (the origination node or a network admin) invites one node with a token (with a public address, the token's enrollment address is that public host, §6), handed over out of band, for example as a QR code. It is written as `msg1:` followed by unpadded base32 of:

| Size | Field |
|---:|---|
| 1 | version: 1 |
| 32 | issuer public key |
| 1 | address family: 1 name, 4 or 6 |
| 4, 16 or 1 + *m* | enrollment host: 4 or 16 address bytes, or a name length *m* then the name ([net.md](net.md), Announce) |
| 2 | enrollment port |
| 16 | secret, used once |
| 4 | expiry, seconds by the issuer's own clock; only the issuer reads it |
| 1 | flags the credential will carry (only the origination node may set *may add* (`--may-add`) or *may gateway* (`--gateway`); a network admin may only issue 0) |
| 2 | offer length, then that many bytes: an MLS offer to embed ([mls.md](mls.md), §5), or 0 |

## 4. Enrollment exchange

The new node connects to the enrollment address over QUIC with TLS 1.3, ALPN `msg-enroll/1`, presenting a self-signed certificate with its own Ed25519 key. The issuer accepts any key on this port, but the handshake still proves the new node holds the key it presents. The new node must check that the issuer's certificate key is the token's issuer public key, and abort otherwise. That check is what makes the reply trustworthy, since the reply carries the network's anchor and keys.

**Addresses** in the request are written as in the token: a family byte (0 none, 1 name, 4 or 6), then 4 or 16 address bytes or a name length then the name, and a 2-byte port; or nothing for 0.

**Request** (new node → issuer), on the first bidirectional stream, at most 1,024 bytes:

| Size | Field |
|---:|---|
| 32 | proof: HMAC-SHA256(secret, `enroll` ‖ the new node's public key ‖ the issuer's node id) |
| 1 | name length, then the new node's name (UTF-8) |
| 1–257 | the address where it accepts connections, or family 0 if it doesn't |

**The issuer checks:**
- the proof matches an invitation that hasn't expired;
- the invitation is unused, or was used by this same key within the last 10 minutes, so a reply lost to a crash can be fetched again.

On both first use and retry, the issuer checks the node ID derived from the requesting TLS key against its network revocation set. For a delegated invitation (§7), it also checks the recorded sponsor. It refuses a revoked requester or sponsor before issuing credentials or radio keys. Refusal leaves the invitation unchanged.

On first use, the issuer records the use and issues the new node's credential, with the token's flags, before replying.

**Reply** (issuer → new node):

| Size | Field |
|---:|---|
| 1 | status: 0 accepted, 1 refused |

If accepted:

| Size | Field |
|---:|---|
| 32 | origination public key |
| 1 | credential count, then the new node's chain (134 bytes each, its own first) |
| 1 | name length, then the issuer's name |
| 2 | the issuer's port for links |
| 1 | radio medium count; for each: name length, name, the 32-byte link key ([link.md](link.md)), then its 12 bytes of radio parameters (below) |

If refused: a reason length (1), then the reason (UTF-8).

**Radio media.** A medium is its name, its link key and its radio parameters. The origination node creates each medium: the link key at random, and the parameters chosen for where the network runs. A medium never changes once created; other parameters, or another key, make another medium, with another name. Medium names are unique within a network. An issuer sends every medium it holds, so a network admin passes on what it was given, and the new node keeps them with its credentials.

**Radio parameters**, 12 bytes:

| Size | Field | Valid |
|---:|---|---|
| 4 | frequency, Hz | 137,000,000 to 3,000,000,000 |
| 4 | bandwidth, Hz | 7,800 to 1,625,000 |
| 1 | spreading factor | 5 to 12 |
| 1 | coding rate: 5 to 8, meaning 4/5 to 4/8 | 5 to 8 |
| 2 | duty cycle, in units of 1/10,000 (0.01%) | 1 to 10,000; 10,000 is no limit |

- **Malformed.** A new node refuses a reply that carries a medium outside these ranges, as it would any malformed reply: the enrollment fails, and it keeps nothing from the reply. The origination node never creates one.
- **One medium, one radio.** A node's radio interface names the medium it is on, and uses the medium's parameters. Nodes on a medium must agree on frequency, bandwidth, spreading factor and coding rate to hear each other at all. The duty cycle is the place's rule for that frequency. A node's hello interval ([net.md](net.md), LinkHello, Imin) and announce budget ([net.md](net.md), Routing, Budget rule) are computed from it, and the link layer enforces that duty cycle across all radio transmissions over a sliding 1-hour window ([link.md](link.md), Sending).
- **Overrides.** A node's operator may override any of its interface's radio parameters, within the ranges above. The interface stays on its medium: it uses the medium's link key, and its address must be unique on it ([link.md](link.md), Conventions). An interface whose frequency, bandwidth, spreading factor or coding rate differs from the medium's hears, and is heard by, only interfaces with the same values, not the medium's other nodes. A duty cycle below the medium's slows the node's hellos and announces. One above it transmits beyond the place's rule. Neither changes the frames. A node with no overrides uses the medium's parameters, so nodes agree by construction unless an operator chooses otherwise.
- **The interface's own settings** are its transmit power and its address ([link.md](link.md), Conventions). The legal power limit depends on the device and its antenna, so each operator sets the power.

The new node then links to the issuer like any neighbor ([net.md](net.md), Connection), at the token's enrollment host and the reply's link port. The reply carries only a port because the new node has just reached the issuer through the token's host. The issuer's own view of its address may be one the new node can't reach, such as a LAN address behind a port forward or an unspecified bind address. The issuer's link listener must therefore be reachable at the token's enrollment host.

## 5. Removal and re-rooting

- **Removing a node:** the origination node revokes its node id ([net.md](net.md), Network revocation). Revoking a network admin voids every credential it issued. Its nodes need new credentials from another network admin, and keep their keys. A revoked node that returns needs a new key and a new credential.
- **Radio:** a revoked node still holds the medium's link key until the key is replaced on every remaining node. It can't be a radio neighbor, since its LinkHello's chain fails ([net.md](net.md), LinkHello); the key only puts its frames on the medium ([net.md](net.md), Known gaps).
- **The origination key** can't be revoked or rotated. Stolen, it can create network admins and revoke every node, and no node can learn it was stolen; lost, no node can be revoked again. Keep it on a device used rarely, with network admins adding nodes day to day.
- **Re-rooting:** if the origination key is compromised, or the revocation limit is reached, a new origination key starts a new network, and every node is issued a new credential.

## 6. Links after enrollment: the inviter and gateways

Which QUIC links a node dials, beyond the peers it is configured with ([net.md](net.md), Connection). No link is a route by itself: routes come only from announces ([net.md](net.md), Routing).

- **The inviter.** A node that enrolled always dials the issuer that enrolled it, as a configured peer. That link carries the node's first announces and table exchange, and nothing else about it is special.
- **Gateways.** A node whose QUIC interface is reachable at a public address may set it (`public`), and announces it ([net.md](net.md), Announce) if it is the origination node or holds a depth-1 credential from the origination node with *may gateway* (`node invite --gateway`). A node that announces an address is a **gateway**. A node configured with `public` that is neither the origination node nor a *may gateway* holder does not announce that address (though a *may add* admin still uses its configured `public` host in its invitation tokens, below). Whether it also offers a service, such as `gateway`, is its configuration ([app.md](app.md) §4).
- **Public address and enrollment.** A node's public address is one host, an IP address or a DNS name, with the port its link listener is reached at from outside (which a port forward may change). A node with a public address writes that host in its invitation tokens, with its enrollment port (§3), and gives that public link port as its port for links in the enrollment reply (§4). The operator forwards the enrollment port to the enrollment listener unchanged: there is no separate public enrollment address. The new node stores its inviter as the token's host with the reply's link port, so a name stays a name.
- **Names.** A node looks a name up before every attempt to dial it, with no cache, so a changed address is used at the next attempt. An address it can use is, from an IPv4 socket, an IPv4 address, and from an IPv6 socket either kind (an IPv4 address as IPv4-mapped). In one attempt it tries each address it can use, in the order looked up, until one connects. A failed lookup, no address it can use, or every one failing, is a failed dial. The rules for an IP address (Choosing, below) apply to the address looked up. Two gateway addresses are the same only if their host text and port are the same: a name is never compared with the addresses it looks up to.
- **Who dials gateways.** A node that announces no address keeps up to *k* gateways dialed, *k* its configuration (2 by default; 0 turns this off). A gateway never dials a gateway on this account. So every link made this way is configured on one side only, at the node without an address, as a link must be ([net.md](net.md), Connection: a link configured on both sides never comes up).
  - **Counting.** Any QUIC link that is up to a node announcing an address counts toward *k*, whoever dialed it: the inviter's, a configured peer's, or an inbound one. So does a chosen gateway while it is being dialed, so that a node doesn't choose more while its dials are under way.
  - **Choosing.** While fewer than *k* count, the node chooses the gateways with the lowest route metric, ties to the lower node id, among those it hasn't chosen yet, and dials their announced addresses. It never chooses one whose address isn't one host's port: unspecified, multicast, broadcast or link-local (which names no host without an interface), or port 0. Private addresses (IPv4 RFC 1918, IPv6 unique local) and loopback are chosen: a gateway on the same LAN, or the same host, is reached at one. It chooses again when its routes or its links change, and at its periodic housekeeping; a change that moves no route (a gateway's new address at the same sequence number, or a node that newly announces one) takes effect at the next of these. It doesn't replace a chosen gateway because a nearer one appears. So the nearest is best-effort while announces arrive: a node's table comes in no particular order, and the first gateways it hears of are chosen.
  - **Deselecting.** A chosen gateway is deselected at once when its route expires or is lost or it is revoked; when its announce no longer carries the address it is dialed at, the next time the node chooses (it may be chosen again at a new one); and at the first failed dial or admission: the connection fails, its credentials don't check, or it refuses the link as configured on both sides. How long a gateway deselected for a failure is skipped depends on the failure:
    - **Refused** (TLS identity or ALPN failure, credential exchange failure or timeout, revocation, or refusal as configured on both sides): skipped for one announce period *P*.
    - **Unreachable** (DNS lookup failure, no usable address, QUIC handshake timeout, or socket/network error, which is indistinguishable from local lack of IP connectivity): skipped with bounded exponential backoff starting at 60 s and doubling on consecutive failures up to min(600 s, *P*) (1, 2, 4, 8, 10 min). The failure count resets when the gateway's link comes up, its route is lost, or its announced address changes.
  - **Stored.** A chosen gateway is stored as a peer, to be dialed again after a restart, only once its link is admitted. Until then the choice is held only while the node runs, so gateways that fail to admit leave nothing stored. One deselected while its dial was under way, whose connection still comes up, is stored as a peer that dialed this node: not dialed, but kept while anything is owed to it.
  - **What is owed** to a deselected gateway stays owed ([net.md](net.md), Custody), and goes over any link that reaches it again.
- **Consequences.**
  - A network made only of gateways makes no links this way: its links must be configured.
  - If an invitee becomes a gateway, its inviter may choose it while the invitee is dialing the inviter. The invitee refuses the inviter's dial (it dials the inviter itself), so the inviter deselects it, and the invitee's next retry of its own dial connects. The same holds for any gateway that dials the node itself (its peer line): choosing it costs one refused dial, it isn't chosen again for a period, and its own dial connects at its next retry, within a minute.

## 7. Delegated invitations (`msg-admin/1`)

A network admin (`MAY_ADD`, §1) that cannot host its own public enrollment listener—such as a mobile device behind NAT—may ask its issuer (the origination home node) to mint a single-use standard-node invitation (§3) on its behalf over direct QUIC.

- **ALPN & listener:** `msg-admin/1`, served on the same QUIC link listener port as `msg-node/1` whenever the origination node has an enrollment listener configured (`enroll` in its configuration). Non-origination nodes refuse delegated `msg-admin/1` requests in v1 (preventing unintended lateral peer-admin delegation). It never uses LoRa airtime and never crosses relays.
- **Admission:** Mutual TLS pinning the issuer's `NodeId` (as on `msg-node/1`), followed by the same stream-0 credential exchange ([net.md](net.md), Connection). The server checks the caller's credential chain against its network anchor and revocation set and requires that the caller hold `MAY_ADD` (either a depth-1 credential with `MAY_ADD` set, or the origination node itself) and that no key in the caller's chain be revoked (re-checked on the event loop before minting). Connections on `msg-admin/1` do not collide with link-direction rules (`CLOSE_BOTH_SIDES`).
- **Stream:** The caller opens one bidirectional stream after stream-0 admission completes, sends one request frame, finishes the send side, and reads one reply frame, all under a single 5 s deadline. One request per stream; a connection closes after the exchange.
- **Framing:** Big-endian integers. All requests begin with `(op: u8, version: u8)`.
  - **`CreateInvite` (`op = 0x01`, `version = 0x01`):**
    - Request body: `ttl_s: u32`, `offer_len: u16`, `offer: [u8; offer_len]` (optional opaque UTF-8 application offer, e.g. a `chat2:` string; `offer_len = 0` means none; `offer_len <= 512`).
    - Reply:
      - Success: `status = 0x00`, `token_len: u16`, `token: [u8; token_len]` (UTF-8 `msg1:` token, §3).
      - Error: `status = 0x01`, `code: u8`, `msg_len: u16`, `msg: [u8; msg_len]` (UTF-8 diagnostic).
    - Error codes: `0x01` `NotAuthorized`, `0x02` `NoEnrollListener`, `0x03` `RateLimited`, `0x04` `Malformed`, `0x05` `Unsupported`.
- **Policy, validation, and bounds:**
  - The server always mints `flags = 0` (standard node). Remote minting of `MAY_ADD` or `MAY_GATEWAY` credentials is never permitted; privileged credentials are issued only locally on the origination node.
  - `ttl_s` must be in `60..=604_800` (1 minute to 7 days); out-of-range values fail with `Malformed`.
  - Before returning a delegated token, the home node commits the requesting admin's node ID alongside the invitation. Admission of a remote mint request is limited to 64 usable invitations for that sponsor and 256 across the issuer. Unused invitations and invitations in the same-key retry window both count. These limits survive restart. A sponsor's revocation immediately retires its invitations and frees those slots. Permanently unusable invitation rows (expired past any same-key retry window, retired, or sponsored by a revoked administrator) are pruned from SQLite and daemon memory after persisting the issuer's serial high-water mark (`invite_serial_floor`) in the same transaction.
  - **Post-restore hold:** restoring an origination node from backup ([backup.md](backup.md) §5) persists a durable hold (`delegated_enroll_paused`) because the backup's `net_revoked` table may predate later administrator revocations. While the hold is set, `msg-admin/1` refuses `CreateInvite` with `NotAuthorized` (local operator `node invite` remains usable). The hold is surfaced in `Status::delegated_enroll_paused` and cleared explicitly by the operator via `node enroll resume <dir>` (`Request::ResumeDelegatedEnroll`) once revocations and administrators are reconciled.
  - A completed enrollment gives the member a credential signed directly by the home node. To remove an already-enrolled member, revoke that member's node ID.
  - The client validates the returned `msg1:` token before accepting it: it must decode cleanly, name the dialed issuer's `NodeId`, carry `flags = 0`, and embed the exact requested `offer`.
  - Because the home node is the token's issuer, the invitee enrolls directly against the home node (§4), receives the home node's `issuer_port` and radio media, and links to the home node as its inviter (§6). The requesting admin's node ID and assigned invite serial are always recorded to the home node's daemon audit log.
  - The 16-byte enrollment secret is carried only inside the mTLS-encrypted `msg-admin/1` stream.

