# Media and attachments

How encrypted media (photos, voice notes, video) travels in Tycus without crossing LoRa or bloating relays and mailbox SQLite logs. An attachment has two parts: an encrypted **blob** stored on a group's mailbox over direct QUIC (`msg-blob/1`), and a small MLS **`Attachment`** descriptor ([mls.md](mls.md) §4) published on the group like any text message.

"Must", "should" and "may" are used in their usual specification sense. Integers are big-endian. `||` is concatenation.

## 1. Model and constraints

- **Two-part delivery.** The sender encrypts the media into a chunked-AEAD blob (§2), uploads it directly over QUIC (`msg-blob/1`, §4) to the first reachable blob-capable mailbox in the group's current mailbox list, and only then publishes the `Attachment` descriptor (§3) on the group.
- **No radio hops, no multi-hop relay.** Bulk blobs never traverse LoRa or mesh custody relays. A mailbox that serves blobs must be directly reachable over IP/QUIC (at its announced address, [enroll.md](enroll.md) §6, or a configured peer address). A LoRa-only node still receives the small MLS descriptor (2 LoRa frames under `net` v5 `CompactRef` when the caption is short) and fetches the blob once it has IP connectivity to a mailbox.
- **Requires a blob-capable mailbox.** A group with no mailboxes ([mls.md](mls.md) §4, §5), or whose listed mailboxes do not serve `msg-blob/1`, cannot send attachments. A sender refuses before uploading or publishing.
- **Multiple mailboxes.** On upload, the sender tries the group's mailboxes in list order and stops at the first one that accepts the blob (1× upload bandwidth). Mailboxes do not sync blobs with each other ([mailbox.md](mailbox.md) §1). On download, a receiver probes the group's mailboxes in list order until one serves the blob. When an admin removes a mailbox from a group ([mls.md](mls.md) §4), un-downloaded blobs stored only on that mailbox are no longer retrievable (blobs already in a member's local cache remain readable), and new uploads use the updated list; graceful two-step migration ([mailbox.md](mailbox.md) §3) avoids mid-upload loss during cutover.
- **No plaintext on the node or mailbox.** The application encrypts before handing ciphertext to its node and decrypts after download. Neither the local node nor the mailbox ever holds the attachment key.
- **Protocol size bounds.** A blob's ciphertext must be at least **17 bytes** (1 byte of plaintext plus 16-byte AEAD tag for legacy format `0x01`; empty blobs are refused; format `0x02` blobs are at least **16,400 bytes**) and at most **32 MiB** (`33,554,432` bytes).

## 2. Blob encryption and addressing

Each attachment is encrypted with a fresh, uniformly random 32-byte key `K` using chunked **ChaCha20-Poly1305** (RFC 8439) in a STREAM construction. Two formats are defined:

- **Format `0x02` (bucket-padded, current):** new uploads use format `0x02` so mailboxes and network observers learn only a coarse power-of-two size bucket instead of exact media byte length.
  - **Bucket function `padded_plaintext_size(plaintext_size)`:** defined for `1 <= plaintext_size <= MAX_PLAIN_LEN`, where `MAX_PLAIN_LEN = 33,546,240` bytes (the largest plaintext whose chunked-AEAD ciphertext fits 32 MiB: 511 full 64 KiB chunks plus a 57,344-byte final chunk, yielding `33,546,240 + 512 × 16 = 33,554,432` bytes). Plaintexts up to **16 KiB** (`16,384` bytes) pad to `16,384` bytes; larger plaintexts pad up to the next power of two (`32 KiB`, `64 KiB`, `128 KiB`, ..., `16 MiB`, `32 MiB`), clamped at `MAX_PLAIN_LEN` (`33,546,240` bytes).
  - **Padding:** on encrypt, the sender appends `padded_plaintext_size(plaintext_size) - plaintext_size` zero (`0x00`) bytes to the plaintext stream before chunked encryption. On decrypt, the receiver writes only the first `plaintext_size` decrypted bytes and must verify that every trailing padding byte is `0x00`, rejecting the blob if any padding byte is non-zero.
- **Format `0x01` (legacy unpadded):** encrypts `plaintext` directly with no padding. Receivers retain full validation and decryption support for format `0x01` so existing attachments remain readable.

Both formats share the same chunked STREAM framing:

- **Chunking:** the plaintext stream (`stream_len = plaintext_size` for format `0x01`, or `padded_plaintext_size(plaintext_size)` for format `0x02`) is split into consecutive chunks of **65,536 bytes** (64 KiB), with the final chunk between 1 and 65,536 bytes. Each encrypted chunk is its plaintext length plus a 16-byte Poly1305 tag, so every non-final encrypted chunk is **65,552 bytes** (`CHUNK_CIPHER_LEN`).
- **Nonce (12 bytes):** `chunk_index (8 bytes, big-endian, starting at 0) || final_flag (1 byte: 0x00 for non-final chunks, 0x01 for the last chunk) || 0x00 0x00 0x00`.
- **AAD (17 bytes):** `format (1 byte: 0x01 or 0x02) || group_tag (16 bytes)`. This binds every chunk to its group and format version, preventing cross-group splicing, replay, or format `0x01`/`0x02` confusion or downgrade (even when `plaintext_size` is an exact power of two ≥ 16 KiB).
- **Blob bytes:** the concatenation of all encrypted chunks with no per-chunk length prefix. Chunk boundaries are deterministic from `CHUNK_CIPHER_LEN` and `ciphertext_size`.
- **Length invariant:** for `1 <= plaintext_size <= MAX_PLAIN_LEN`, let `stream_len = plaintext_size` (format `0x01`) or `padded_plaintext_size(plaintext_size)` (format `0x02`), and `chunks = ceil(stream_len / 65,536)`. Then:

  `ciphertext_size == stream_len + 16 * chunks`

  A receiver must check this exact relation against the descriptor's `format`, `plaintext_size`, and `ciphertext_size`, and verify `17 <= ciphertext_size <= 33,554,432`, before fetching or decrypting.
- **Blob id (32 bytes):** `SHA-256(blob_bytes)` over the complete concatenated ciphertext (including encrypted padding for format `0x02`).
  - On upload, the mailbox hashes the received ciphertext and verifies it equals `blob_id` before committing the blob (§4); `msg-blob/1` is format-agnostic and requires no wire changes for format `0x02`.
  - On download, the application verifies each chunk's Poly1305 tag as it arrives (detecting corruption or tampering immediately and allowing resume on `65,552`-byte chunk boundaries), checks every trailing padding byte is `0x00` (format `0x02`), and verifies `SHA-256(blob_bytes) == blob_id` on completion. Because `final_flag = 0x01` is authenticated in the final chunk's nonce, truncating a blob at any earlier chunk boundary fails decryption immediately.

## 3. MLS attachment descriptor (`Plain::Attachment`)

Carried as `App` plaintext type **4** ([mls.md](mls.md) §4): `[type = 4][msg_id 8][body]`.

### Format `0x01` and `0x02` body

Formats `0x01` (legacy unpadded) and `0x02` (bucket-padded, emitted for new uploads) share the exact same field layout, distinguished by the leading `format` byte:

| Size | Field |
|---:|---|
| 1 | `format`: `0x01` (legacy unpadded) or `0x02` (bucket-padded) |
| 1 | `media_kind`: `1` photo, `2` audio, `3` video |
| 1 | `mime_len` (1 to 64), then `mime` (lowercase ASCII MIME type, e.g. `image/webp`, `image/jpeg`, `audio/ogg`, `video/mp4`) |
| 32 | `blob_id`: `SHA-256(blob_bytes)` (§2) |
| 32 | `key`: 32-byte ChaCha20-Poly1305 key (§2) |
| 4 | `plaintext_size` (bytes, > 0; true unpadded media size) |
| 4 | `ciphertext_size` (bytes, 17 to 33,554,432; padded ciphertext size for format `0x02`) |
| 2 | `width` (pixels; `0` if not applicable, e.g. audio) |
| 2 | `height` (pixels; `0` if not applicable) |
| 4 | `duration_ms` (milliseconds; `0` if not applicable, e.g. photo) |
| 1 | `preview_len` (0 to 64), then `preview` bytes: ThumbHash for photo or video, quantized amplitude peaks (1 byte per bar, `0`–`255`) for audio, or empty |
| 2 | `caption_len` (0 to 4,000), then `caption` (UTF-8) |

- **Forward compatibility.** An `Attachment` with an unknown `format` byte (neither `0x01` nor `0x02`) is ignored, like an unknown application message type ([mls.md](mls.md) §4).
- **Validation (formats `0x01` and `0x02`).** A receiver must refuse the message as malformed if:
  - `media_kind` is not in `{1, 2, 3}`;
  - `mime_len` is `0` or over `64`, or `mime` contains non-ASCII, uppercase, whitespace, or control bytes;
  - `plaintext_size == 0`, `ciphertext_size` is outside `17..=33,554,432`, or `(format, plaintext_size, ciphertext_size)` violates §2's length invariant;
  - `preview_len > 64` or `caption_len > 4,000`, or `caption` is not valid UTF-8;
  - any trailing bytes remain after `caption`.
- **Size and LoRa framing.** Without a caption, a typical photo or voice descriptor is ~120–145 bytes of plaintext (~336–440 bytes on the wire in `net` v5 `CompactRef` after 104-byte MLS padding), fitting in **2 LoRa frames**. Even with a maximum 4,000-byte caption, the encrypted envelope fits well within the 16,338-byte group payload limit ([net.md](net.md), Data).
- **Dedup, acks, and retries.** Identical to `Text` ([mls.md](mls.md) §4): deduplicated by `(sender, msg_id)`; the mailbox sends `Stored` once the MLS `Attachment` message is in its log; if no `Stored` arrives by `Sent.expires_s`, the sender retries the MLS message (re-encrypted in the current epoch, up to 3 attempts) **without re-uploading the blob**.

## 4. QUIC blob protocol (`msg-blob/1`)

### Connection and admission

- **Transport:** QUIC (RFC 9000) with TLS 1.3 on the node's **same QUIC listener port** as `msg-node/1` ([net.md](net.md), Connection), distinguished by ALPN **`msg-blob/1`**.
- **Capability discovery:** A node without `mailbox_blobs` enabled (§5) must not advertise `msg-blob/1`, so TLS ALPN negotiation rejects blob connections immediately.
- **Certificates:** Mutual TLS with self-signed Ed25519 certificates ([net.md](net.md), Connection). The client pins the mailbox's expected `NodeId` from the group's current mailbox list; the server takes the client's `NodeId` from its certificate key.
- **Isolation from mesh links:** A `msg-blob/1` connection is short-lived and independent of `msg-node/1`. It never triggers the "configured on both sides" check, never creates or modifies neighbor/link state, and does not share `msg-node/1`'s hop stream limits. Admission concurrency and per-source rate limits apply as on `msg-node/1` ([net.md](net.md), Connection), with flow-control windows sized for bulk transfers (e.g. 1–2 MiB per stream) and an idle timeout suited to mobile transfers (e.g. 30 s, client keep-alive 5 s).
- **Network admission (stream 0):** Immediately after the TLS handshake, before any blob request, the client opens the first bidirectional stream and exchanges network credentials identically to `msg-node/1` ([net.md](net.md), Connection):
  1. Client writes `[cred_count 1][chain 134 × n][revocation_digest 4]` and finishes its write side.
  2. Server verifies the client's chain against the network's origination key, TLS public key, and its own network revocations ([enroll.md](enroll.md) §2). If valid, it writes its own chain and digest and finishes the stream; otherwise it closes the connection (`CLOSE_CREDENTIALS = 1`).
  3. Client verifies the server's chain against its own network revocations, closing the connection on failure.
  4. Before serving requests, the server rechecks every key in the client's chain against current network revocations and registers the connection in the same event-loop turn. A revocation received during the exchange or after registration closes the connection with `CLOSE_REVOKED = 3` if it names any key in the chain.
  5. Live `msg-blob/1` connections are bounded globally (**256** connections) and per authenticated node (**4** connections). A connection that would exceed either limit is closed at registration with `CLOSE_BUSY = 4`; closing a connection (or revoking it) releases its slot.

  Unlike `msg-node/1`, `msg-blob/1` does not run a network revocation record sync when digests differ.

### Requests and replies

After stream 0 succeeds, the client sends one request per subsequent bidirectional stream. Every request starts with `[op 1][version 1]`; this specification defines version `0x01`.

A server answers an unknown `version` or `op` with `Err(Unsupported)`, not silence.

The server allows up to 64 active requests across all connections and up to eight per authenticated node across its connections. Both uploads and downloads count from stream admission. A full pool returns `Err(Busy)`. The server resets a request after 30 seconds without stream progress or 15 minutes total, including the wait for the peer to finish. A timeout affects only that request. A client may retry an upload or resume a download. A client applies the same two limits to its own requests, with one exception: once an upload's body is written, what the transport still buffers drains at the uplink's speed and shows no progress, so from then on only the 15-minute limit applies, to the rest of the upload and the wait for the reply.

#### `Put` (op `0x01`): upload a blob

**Request header (176 bytes):**

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | `0x01` (`Put`) |
| 1 | 1 | `0x01` (version) |
| 2 | 16 | `tag`: group tag |
| 18 | 32 | `blob_id`: expected `SHA-256(blob_bytes)` |
| 50 | 4 | `size`: `ciphertext_size` in bytes |
| 54 | 122 | `publish_cap`: format-`0x01` capability ([net.md](net.md), Capability) |

Immediately after the 176-byte header, the client streams `size` bytes of ciphertext and finishes its write side.

**Server checks** (performed on the header *before* writing body bytes to disk; on any refusal the server sends `Err` immediately and stops reading the stream):
1. `17 <= size <= 33,554,432`; else `Err(TooLarge)` (if over 32 MiB) or `Err(Malformed)` (if under 17 B).
2. `publish_cap` is a valid format-`0x01` capability for `tag`, held by the client's mTLS `NodeId`, with right `Publish (2)`, signed by `tag`'s admin; else `Err(NotAuthorized)`.
3. This mailbox serves `tag` ([mailbox.md](mailbox.md) §3); else `Err(NotServed)`.
4. `publish_cap` is not revoked in `tag`'s revocations; else `Err(NotAuthorized)`.
5. If `(tag, blob_id)` is already stored: if its stored size equals `size`, reply `Ok` immediately (idempotent); otherwise reply `Err(HashMismatch)`.
6. `max(size, 4096) <= mailbox_blobs` total cap (each stored object is charged at least 4,096 bytes, §5); else `Err(Full)`.
7. Reserve `max(size, 4096)` against free space on the blob filesystem after subtracting `storage_reserve`, outstanding upload reservations, and queued database writes on the same filesystem. Return `Err(Busy)` when that space is unavailable. As staged bytes reach disk, the reservation shrinks by the number written (bounded by the reservation). Finishing or cancelling the request releases its remaining reservation. The daemon uses the same available-space calculation when its database shares the blob filesystem.

The server then streams exactly `size` bytes into a temporary file on the blob filesystem while computing `SHA-256`, monitoring for group removal, capability revocation, or connection revocation while the body is in flight. If the stream ends early, carries extra bytes, or its digest differs from `blob_id`, the server deletes the temporary file and replies `Err(HashMismatch)`. Before committing, the server re-checks that `tag` is still served, has not been removed since the upload began, and that `publish_cap` and the client's network credential have not been revoked, serialized against group removal and revocation; otherwise it discards the staged file without creating the group directory or evicting other groups' blobs and replies `Err(NotServed)` or `Err(NotAuthorized)`. Otherwise it flushes and atomically renames the file into place, runs eviction (§5) if needed, and replies `Ok`.

#### `Get` (op `0x02`): download a blob (resumable)

**Request (176 bytes, then client finishes its write side):**

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | `0x02` (`Get`) |
| 1 | 1 | `0x01` (version) |
| 2 | 16 | `tag`: group tag |
| 18 | 32 | `blob_id` |
| 50 | 4 | `offset`: byte offset to resume from (`0` for start) |
| 54 | 122 | `subscribe_cap`: format-`0x01` capability ([net.md](net.md), Capability) |

**Server checks (in order):**
1. `subscribe_cap` is a valid format-`0x01` capability for `tag`, held by the client's mTLS `NodeId`, with right `Subscribe (1)`, signed by `tag`'s admin; else `Err(NotAuthorized)`.
2. This mailbox serves `tag`; else `Err(NotServed)`.
3. `subscribe_cap` is not revoked in `tag`'s revocations; else `Err(NotAuthorized)`. (A removed member is refused entirely, matching [mailbox.md](mailbox.md) §6.)
4. `(tag, blob_id)` exists in `tag`'s blob store; else `Err(NotFound)`.
5. `offset <= stored_size`; else `Err(BadOffset)`.

Clients should resume on a multiple of `65,552` bytes (`CHUNK_CIPHER_LEN`) so each resumed chunk can be AEAD-verified immediately on arrival; the server accepts any offset `0..=stored_size`.

On success, the server writes `[0x00][total_size 4]`, streams `stored_size - offset` bytes starting at `offset`, and finishes the stream.

A receiver that learns a `total_size` other than the descriptor's `ciphertext_size` cancels the download, removes its partial file and reports the attachment as failed: the blob is not the one the message described, whatever its content.

#### Reply format

| Status | Bytes |
|---|---|
| `Ok` (`Put`) | `0x00` |
| `Ok` (`Get`) | `0x00` · `total_size` (4) · remaining ciphertext bytes |
| `Err` | `0x01` · `code` (1) · `detail_len` (2) · `detail` (UTF-8, at most 64 bytes) |

**Error codes:**

| Code | Name | Meaning |
|---:|---|---|
| 1 | `NotAuthorized` | Invalid or revoked capability |
| 2 | `NotServed` | Mailbox does not serve this group |
| 3 | `NotFound` | Blob not present (never uploaded, expired, or evicted) |
| 4 | `TooLarge` | Exceeds 32 MiB protocol limit |
| 5 | `Full` | Blob exceeds the mailbox's configured `mailbox_blobs` total |
| 6 | `HashMismatch` | Ciphertext length or SHA-256 did not match `blob_id` |
| 7 | `BadOffset` | `Get` offset exceeds stored blob size |
| 8 | `Malformed` | Invalid request framing or zero/short size |
| 9 | `Unsupported` | Unknown op or protocol version |
| 10 | `Busy` | Temporary refusal (storage low or transfer concurrency cap); retryable |

Ops `0x03` and `0x04` are reserved for future resumable uploads.

## 5. Mailbox blob storage, retention, and eviction

- **Opt-in configuration.** Switched on by `mailbox_blobs <total_bytes>` in `node.conf` (at least **4,096** bytes), separate from `mailbox <bytes>`. Requires `mailbox` to be enabled; configuring `mailbox_blobs` without `mailbox` is a configuration error. As in [mailbox.md](mailbox.md) §1, a node that holds stored blobs whose configuration later omits `mailbox_blobs` refuses to start so a configuration mistake never silently discards media.
- **Filesystem-backed.** Blobs are stored as immutable files outside SQLite — under `<data>/blobs/<group_tag_hex>/<blob_id_hex>` (or an operator-configured directory) — so media never enters SQLite's WAL or competes with the 1 MiB message/commit log. Incomplete uploads are staged in `<blobs>/.tmp/` and swept on startup.
- **Group scoping and removal.** Blobs are scoped per group tag. When a group's admin revokes the mailbox's subscribe capability or is revoked from the network ([mailbox.md](mailbox.md) §3), the mailbox drops the group's entire blob directory along with its message log, serialized with in-flight commits so an upload started before removal cannot recreate the directory.
- **Retention (TTL).** Each blob is removed **30 days** after it was stored (measured on the mailbox's own clock), matching message logs ([mailbox.md](mailbox.md) §4).
- **Per-object accounting and fair-share eviction.** Unlike message logs (which reserve 1 MiB per group at `Join`), blob storage does not reserve quota per group at `Join` and never causes `Join` to return `Refused(full)`. To bound filesystem block, inode, and in-memory index overhead from small blobs, each stored blob is charged `max(ciphertext_size, 4096)` bytes against `mailbox_blobs`, and total stored objects across all groups are capped at **131,072** blobs. The same accounting and limits are reconciled on startup. When committing a new blob pushes total charged bytes above `mailbox_blobs` or total stored blobs above the object cap:
  1. When over `mailbox_blobs`, select the served group currently holding the **most total charged bytes** (ties broken by lexicographically smallest `group_tag`). Otherwise (over the object cap only), select the served group holding the **most blobs** (ties broken by most charged bytes, then smallest `group_tag`).
  2. Delete that group's **oldest blob** by stored timestamp (ties broken by smallest `blob_id`), never deleting the blob just being committed.
  3. Repeat until both total charged bytes are at or below `mailbox_blobs` and total blobs are at or below the object cap.

  This strictly bounds total disk, inode, and index usage while preventing one heavy media group from evicting quiet groups' photos unless those quiet groups themselves exceed fair share.

## 6. App interface

Blob transfers cross the node–application boundary ([app.md](app.md) §4–§7) by **file-path handoff** with **non-blocking requests**, preserving both "applications never touch the network" and `app.sock`'s strict 1:1 request–reply framing:

| Request | Effect | Reply |
|---|---|---|
| `BlobPut { tag, blob_id, path }` | Start uploading the ciphertext file at `path` to the first reachable mailbox listed on `tag`'s subscription, using this node's stored `Publish` capability for `tag`. Refused immediately with `Err` if `tag` is not subscribed by this application, has no `Publish` capability, lists no mailboxes, or no listed mailbox has a dialable address. Idempotent if an identical upload is already running. | `Ok` |
| `BlobGet { tag, blob_id, path }` | Start downloading `(tag, blob_id)` into `path`, probing `tag`'s listed mailboxes in order with this node's stored `Subscribe` capability. If a partial file already exists at `path`, resume from `floor(file_len / 65,552) * 65,552`. Idempotent if an identical download is already running. | `Ok` |
| `BlobStatus { tag, blob_id }` | Report current progress and outcome of the most recent transfer for `(tag, blob_id)`. | `BlobState { state, bytes_done, bytes_total, error }` |
| `BlobCancel { tag, blob_id }` | Abort an in-flight upload or download for `(tag, blob_id)`. | `Ok` |

- **`state`** is one of `Running`, `Done`, `Failed`, `Cancelled`, or `Unknown`.
- **Volatile state.** Transfer status is kept in memory only (cleared on node restart). On restart, an application simply re-issues `BlobGet` (resuming from the partial file on disk) or `BlobPut`. Each `BlobPut` or `BlobGet` snapshots `tag`'s current mailbox list when started; an in-flight transfer continues against that snapshotted list if `SetMailboxes` updates `tag` mid-transfer, while subsequent transfers use the updated list.
- **Permissions and bounds.** Because application and node run as the same user on the same device ([app.md](app.md) §1–§2), the application passes paths its user can read/write. The node bounds concurrent transfers per application (e.g. 8) to cap memory and open sockets.

## 7. Client media profiles and UX guidance (informative)

### Client encoding defaults

| Kind | Target format | Encoding & size caps | Preview field |
|---|---|---|---|
| **Photo** *(Phase 1 MVP)* | `image/jpeg` | Apply EXIF orientation to pixels, strip all EXIF/metadata, downscale longest edge to ≤ **2048 px** (~quality 80), client cap **2 MiB**. A source image that would decode to more than 512 MiB of pixels (about 179 megapixels of RGB) is refused before decoding; the same bound applies to a video's poster | ThumbHash (~25–35 B) |
| **Audio** *(Phase 1b)* | `audio/ogg` (Opus) | Mono 24 kbps VBR, max **5 min**, client cap **2 MiB** | Quantized amplitude peaks (e.g. 24–32 B) |
| **Video** *(Phase 2)* | `video/mp4` (H.264 / AAC) | Client-side transcode to ≤ **720p**, client cap **25 MiB** | ThumbHash of poster frame (~25–35 B) |

### Sending and downloading

Incoming shares stage at most 10 items and 512 MiB in total, including at most 50 MiB per photo, and discard any oversized batch. Staging enforces a 15-second idle timeout without progress and a two-minute total deadline, with per-share staging directories removed immediately on failure, cancellation, timeout, or once the picker finishes using the files. On Android, one incoming share is accepted at a time from receipt of the intent until the picker finishes, copied by a private worker process that exits on deadline or cancellation, and a new media share starts once the previous batch's files have been removed. On iOS, the Share Extension stages items sequentially in 64 KiB chunks into an isolated per-share App Group directory with user cancellation and deadline enforcement, and the host app re-validates all per-item and aggregate limits while moving the batch into its own per-share cache directory until released by the picker.

- **Send flow (v1):** Check the group has at least one mailbox and a reachable IP path (fail cleanly if offline or LoRa-only; no background offline upload queue in v1). Encode/strip metadata, encrypt to a temporary ciphertext file (§2), call `BlobPut` and poll `BlobStatus` for progress/completion, then publish `Plain::Attachment` via `Send` and remove the temporary ciphertext file (storing the media in the local cache, encrypted at rest when a local vault is active).
- **Download policy:** Render the `Attachment` bubble immediately from its MLS descriptor (ThumbHash/waveform, dimensions/duration, caption). By default, auto-download photos and voice notes (≤ 2 MiB) whenever a mailbox is IP-reachable (with a user setting for *any IP* / *Wi-Fi only* / *manual*), and **always tap-to-download** for video (and any attachment over 2 MiB).
- **Received photos:** The app is never given a received photo's bytes. A photo over **4 MiB** is refused before it is downloaded. When a photo's download finishes, the receiver decodes it itself, taking only JPEG, at most **4096 px** a side, at most **10,000** markers and at most **20** scans, scales it to at most **2048 px** on its longest edge as a sender does (Client encoding defaults), and caches its own JPEG encoding of the result, one photo at a time. Any other photo fails the download, and nothing is cached. Markers (`0xff` followed by anything but `0x00` or `0xff`) and scans (`0xff 0xda`) are counted over the whole file, before decoding, because a small file can otherwise keep the decoder busy for minutes. The app's image decoders unpack what they draw at full pixel size, a file of a few hundred kilobytes can claim dimensions that take gigabytes there, and a check of the received file's header does not hold, because two parsers can be made to read different sizes from one file. The cached photo is therefore not byte-identical to what was sent. Other kinds of attachment are cached as received.
- **Local cache:** Store cached media in a bounded LRU cache (default **512 MiB**) with a manual clear option in Settings, which also removes partial downloads; evicted media can be re-fetched while still retained by the group's mailbox. When local encryption at rest is enabled ([vault.md](vault.md) §4.3), cached blobs are stored as chunked AEAD `.enc` files under `media_cache/blobs/` and played/viewed without writing plaintext media to disk.
- Identify a local attachment by its conversation, sender and message ID. Look up its MLS-authenticated descriptor in history before returning a file or transfer status. The plaintext cache, resumable download and decryption staging files use `SHA-256("tycus/attachment-cache/v2" || tag || descriptor)`, with the raw 16-byte tag and complete encoded descriptor from §3 (including its leading format byte). Distinct descriptors for the same ciphertext have separate entries. Drop legacy cache entries and partial downloads keyed only by blob ID on upgrade. The mailbox still uses the ciphertext blob ID for network transfers.

### Deferred work

Resumable uploads (`msg-blob/1` ops `0x03`/`0x04`), a persisted offline pending-upload queue, P2P QUIC blob fetch for mailbox-less groups, and Codec2 LoRa-native voice notes are explicitly outside v1 and left for future extensions if field usage warrants them.
