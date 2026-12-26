# Identity backup and restore

How a node's identity, network enrollment, and chat state are exported into a single passphrase-encrypted `.tycus` backup file and restored onto a fresh install or replacement device without leaving ghost members on rosters, colliding on network message IDs or radio replay windows, or reusing MLS sender-ratchet keys.

"Must", "should" and "may" are used in their usual specification sense. Integers are big-endian. `||` is concatenation.

## 1. Model and scope

- **One backup format.** There is one encrypted `.tycus` file format for both mobile apps and CLI nodes (including origination, network-admin, and relay nodes). There is no separate unencrypted key export and no QR-encoded identity export.
- **Single-device identity.** Tycus does not support two live copies of the same node key (`NodeId`). Running two copies concurrently causes QUIC link replacement ([net.md](net.md), Connection), conflicting message IDs, radio replay-window mismatches, and — for groups the node administers — MLS epoch forks. A backup is for disaster recovery or a one-shot device move, not multi-device sync.
- **What travels:**
  - the node's Ed25519 private seed (`node.key`);
  - network enrollment: the origination public key, this node's credential chain ([enroll.md](enroll.md) §2), its inviter and enrolled peers, its radio media (link keys and radio parameters, [enroll.md](enroll.md) §4), its permanent network revocation records, and the highest invitation serial known to the issuer at export;
  - monotonic counters needed to resume safely: the node's message-id counter (`next_msg`) and the highest radio interface boot epoch (`max_boot`);
  - network group membership: local subscriptions, mailbox lists, pull cursors, publish capabilities, and group revocations (excluding `mailbox_log` and `app_requests`);
  - for nodes with chat state: display name and counter, known member names, conversations, group metadata/avatars, local message history, message reactions, deletion tombstones, and rejoin proofs (`joins`) for member conversations.
- **What does not travel:**
  - pending enrollment invitations and same-key redemption retries. After restoring the issuer, issue a new invitation to anyone who still needs to enroll. Existing credentials continue to work subject to the restored revocation state;
  - ephemeral node custody, outbox, inbox, dedup (`seen`), retained messages, trees, verified capability caches, and pending timers (equivalent to a state reset);
  - OpenMLS private keys, ratchet state, and admin chat offers. A restored admin reads old conversations as history. A restored member requests a fresh Welcome (§5);
  - local media caches (re-downloadable from mailboxes within retention, [media.md](media.md) §5);
  - device-local hardware radio bindings (`lora app ble:…`, `usb:…`, or host serial paths in `node.conf`) and ephemeral LoRa radio-neighbor link rows.

## 2. Recovery passphrase and key derivation

- **Default mobile/interactive recovery code:** a uniformly random **30-digit decimal code** (~99.66 bits of entropy), displayed and entered in six hyphen-separated 5-digit groups:

  `12345-67890-12345-67890-12345-67890`

  The canonical KDF input for a 30-digit recovery code is the **30 ASCII digit bytes** (`0x30`–`0x39`) with hyphens and ASCII whitespace stripped.
- **Custom CLI passphrases:** a CLI operator may supply an arbitrary UTF-8 passphrase (read from TTY or stdin, never command-line arguments). When a supplied string consists solely of ASCII digits, hyphens (`-`), and ASCII whitespace whose digits total exactly 30, implementations normalize it to those 30 ASCII digits so pasted recovery codes round-trip identically between CLI and mobile apps; any other UTF-8 string is passed to the KDF verbatim.
- **KDF:** **Argon2id** (RFC 9106, version `0x13`), producing a 32-byte encryption key `K`:

  `K = Argon2id(password = passphrase_bytes, salt = header.salt, m = m_cost_kib, t = t_cost, p = p_cost, tag_len = 32)`

- **Parameters:**
  - **Recommended defaults (mobile and desktop):** `m_cost_kib = 65,536` (64 MiB), `t_cost = 3`, `p_cost = 1`.
  - **Constrained devices (e.g. OpenWrt CLI):** may lower `m_cost_kib` down to `16,384` (16 MiB).
  - **Import bounds:** an importer must refuse any header whose parameters fall outside `16,384 <= m_cost_kib <= 262,144`, `2 <= t_cost <= 16`, or `1 <= p_cost <= 4` before running Argon2id, preventing both weak-parameter downgrade and memory-exhaustion DoS.

## 3. Encrypted file format (`.tycus`)

A `.tycus` file consists of a 36-byte unencrypted header followed by STREAM-encrypted ciphertext chunks.

### Header (36 bytes)

| Offset | Size | Field | Value / Notes |
|---:|---:|---|---|
| 0 | 8 | `magic` | ASCII `TYCUSBAK` (`54 59 43 55 53 42 41 4b`) |
| 8 | 1 | `version` | `0x01` |
| 9 | 1 | `kdf` | `0x01` (Argon2id v0x13) |
| 10 | 4 | `m_cost_kib` | Argon2id memory in KiB (`u32`, big-endian) |
| 14 | 4 | `t_cost` | Argon2id iterations (`u32`, big-endian) |
| 18 | 1 | `p_cost` | Argon2id parallelism (`u8`) |
| 19 | 1 | `compression` | `0x00` none, `0x01` bzip2 |
| 20 | 16 | `salt` | 16 uniformly random bytes |

A reader must refuse any file with wrong `magic`, unknown `version`, unknown `kdf`, unknown `compression`, or out-of-bounds KDF parameters.

### STREAM encryption

The payload (raw CBOR when `compression = 0x00`, or bzip2-compressed CBOR when `compression = 0x01`) is encrypted with **ChaCha20-Poly1305** (RFC 8439) using key `K` (§2) in 64 KiB chunks, matching [media.md](media.md) §2:

- **Chunking:** plaintext (`len > 0`) is split into consecutive chunks of **65,536 bytes**, with the final chunk between 1 and 65,536 bytes. Each encrypted chunk carries a 16-byte Poly1305 tag (`65,552` bytes for every non-final chunk).
- **Nonce (12 bytes):** `chunk_index (8 bytes, big-endian, starting at 0) || final_flag (1 byte: 0x00 non-final, 0x01 final) || 0x00 0x00 0x00`. Because each export uses a fresh random 16-byte `salt`, `K` is unique per export.
- **AAD (36 bytes):** the exact 36-byte file header. Any modification to KDF parameters, compression flag, or version fails authentication on the first chunk.
- **Size bounds:** export and import must enforce a hard maximum of **128 MiB** on the encrypted file and **256 MiB** on the full uncompressed CBOR payload. Export counts the CBOR bytes before compression, including metadata and the chat database. Import enforces the same ceiling during decompression. Truncation at any chunk boundary fails authentication because `final_flag = 0x01` is bound into the final chunk's nonce.

## 4. Plaintext payload (CBOR)

The decrypted (and decompressed) plaintext is a single deterministic CBOR map (RFC 8949) with unsigned integer keys. Unknown optional map keys in future minor extensions may be ignored; missing required keys or type mismatches must be refused.

| Key | Name | CBOR type | Required | Contents |
|---:|---|---|:-:|---|
| 0 | `created_at_s` | `u64` | yes | Export wall-clock time (Unix seconds, informational) |
| 1 | `node_seed` | `bytes(32)` | yes | Ed25519 private seed (`node.key`) |
| 2 | `node_name` | `text` | yes | Single-token node config name (`node.conf` `name`) |
| 3 | `next_msg` | `u64` | yes | Node message-id counter at export (`node_meta.next_msg`) |
| 4 | `max_boot` | `u16` | no | Maximum `boot:<iface>` counter held in `node.db::kv`, if any |
| 5 | `network` | map | no | Network enrollment: `{ 0: origination (bytes(32)), 1: chain (bytes, 0..=268) }` |
| 6 | `peers` | array of maps | no | Enrolled peers: `{ 0: iface (text), 1: node_id (bytes(16)), 2: name (text), 3: addr (optional text), 4: dial (bool), 5: inviter (bool) }` |
| 7 | `media` | array of maps | no | Radio media: `{ 0: name (text), 1: key (bytes(32)), 2: radio (bytes(12)) }` ([enroll.md](enroll.md) §4) |
| 8 | `net_revoked` | array of `bytes` | no | Permanent network revocation records ([net.md](net.md), Network revocation) |
| 9 | *(retired)* | — | no | Reserved (formerly pre-`v0.1.0-rc6` invitation list). Omitted on export and ignored on import. |
| 10 | `membership` | map | no | Node membership: `{ 0: subs (array), 1: publish (array), 2: revoked (array) }` — each encoded in its [net.md](net.md) wire/spec byte layout, with `sub` carrying `{ 0: tag (bytes(16)), 1: roots (bytes), 2: cap (optional bytes), 3: app (text), 4: mailboxes (bytes), 5: cursor (optional bytes(24)), 6: pulled_from (optional bytes(16)) }` |
| 11 | `chat` | map | no | Chat backup: `{ 0: schema (u32), 1: db (bytes) }`, where `db` is a sanitized, `VACUUM`ed SQLite `chat.db` image (§5) |
| 12 | `invite_serial_floor` | `u32` | no | Highest invitation serial known at export. |

### Export-time sanitization of `chat.db`

Before embedding `chat.db` into key `11`:

1. Take a consistent point-in-time snapshot of `chat.db` into a private temporary file (mode `0600`, `secure_delete = ON`). When `chat.db` is encrypted at rest ([vault.md](vault.md) §4.2), snapshot into an ephemeral encrypted copy first, sanitize and `VACUUM`, and emit plaintext SQLite via `sqlcipher_export` only immediately before STREAM encryption so pre-sanitized OpenMLS secrets never sit on disk in plaintext.
2. Strip OpenMLS group state and all private key material. Keep conversation metadata (including local `replaces_tag` / `superseded_by` re-home links), history, message reactions, deletion records and member rejoin proofs.
3. Mark the admin's conversations closed in the snapshot. Discard their chat offers, roster-scoped offer bindings, pending migration notices, staged member key-rotation updates, admin mailbox capability tracking, and cached Welcomes.
4. Clear ephemeral actions, pending messages, pending self-update key-rotation state, the pending daemon acknowledgment, and diagnostics (both on export and defensively on import). An outgoing message still waiting for delivery is marked not delivered, in every conversation. Recovery must never send queued work from the snapshot.
5. Run `VACUUM` on the temporary copy to remove deleted secret pages from the exported bytes, then remove the temporary file.

## 5. Import validation and restoration rules

Run `node import <new-dir> <file>` with the recovery code or passphrase on stdin. Choose a destination path that does not exist. The importer prepares the identity, configuration and databases together in a private sibling directory. After validation and recovery it publishes that directory in one atomic operation that requires the destination to be absent. If two processes import to the same destination, only one can publish there.

If the importer stops before publication, retry with the same destination. An interrupted import may leave a private staging directory containing sensitive identity material. After confirming that the import has stopped, remove its abandoned `.tycus-restore-*` directory from the destination’s parent. If the destination appeared before the interruption, it contains the complete restore. Stop the old node before starting the restored identity, and point the service at the new directory.

### Validation (before committing anything to the target directory)

1. Decrypt and authenticate all chunks (§3) and decode the CBOR payload (§4).
2. Derive the Ed25519 public key and `NodeId` from `node_seed`.
3. If `network` is present:
   - if `origination == self.public`, `chain` must be empty (origination node);
   - otherwise verify `chain` against `self.public`, `origination`, and `net_revoked` ([enroll.md](enroll.md) §2).
4. Validate every `media` entry's name and 12-byte radio parameters ([enroll.md](enroll.md) §4) and ensure medium names are unique.
5. Validate every `net_revoked` record, `membership` capability, and `membership` revocation against its format/signature rules; every `publish` capability must name `self.node_id`, and every `subs` entry's `mailboxes` list must contain at most 8 distinct node ids excluding `self.node_id`.
6. If `chat` is present, verify `chat.schema` is supported by this build's `chat.db` migration track (`floor <= schema <= latest`), and run defensive SQLite validation (`SQLITE_DBCONFIG_DEFENSIVE`, `PRAGMA trusted_schema = OFF`, `PRAGMA quick_check`, and rejecting any `trigger`, `view`, virtual table, or schema element that calls a function) before copying or importing via `sqlcipher_export` ([vault.md](vault.md) §6).
7. If `peers` is present, refuse a row that names `self.node_id`, more than 4,096 distinct peers, and more than 64 peers with `dial` set. Addresses and names are restored as enrollment stored them.

### Counter advancement and state seeding

1. **Write `node.key`** (mode `0600`) with `node_seed` (or wrapped under the target's local vault key when restoring into an encrypted directory, [vault.md](vault.md) §6), and write a fresh `node.conf` (using `node_name`, default QUIC interface `quic0`, `unicast_receiver chat` when chat is enabled; no hardware radio interface lines are copied).
2. **Restore `chat.db`** (when key `11` is present):
   - copy the sanitized SQLite image into `<dir>/chat.db` (mode `0600`) — or, when restoring into an encrypted directory, import the validated image into a SQLCipher-keyed `<dir>/chat.db` via `sqlcipher_export` + `sqlite_sequence` deduplication and remove the plaintext staging copy ([vault.md](vault.md) §6) — then run standard `chat.db` migrations;
   - **Non-admin member groups:** for every conversation where `admin != self.node_id` and a `joins` row exists, and that is not closed or is closed and waiting to rejoin ([mls.md](mls.md) §6, Closing):
     - set `conversations.out_of_sync = 1`;
     - extract the saved offer `proof` from `joins.knock`;
     - generate a fresh `KeyPackage`, store the new `Knock` in `joins` with `state = 'rejoining'`, and queue `Action::SendTo { dest: admin, payload: knock }`.
     - When the admin processes the re-`Knock` ([mls.md](mls.md) §5, "Knocking again"), it atomically removes the old leaf, adds the new leaf in one `Commit`, and replies with a fresh `Welcome` — avoiding any MLS sender-ratchet reuse and evicting any stray old device copy from future epochs.
     - While awaiting the `Welcome`, all restored chat history remains readable; the user can manually trigger a retry (`rejoin`) if the admin was offline past the unicast TTL.
   - **Admin groups:** the backup cannot establish who was removed after export. Treat every conversation administered by the restored identity as closed, even when an older backup contains a valid MLS group, admin mailbox capability tracking, and cached Welcomes. Discard that state and keep local history readable. To resume messaging, create a new group and invite each intended recipient explicitly — either manually or via explicit-recipient re-home (`MigrateOffer`, [mls.md](mls.md) §5, *Re-homing a group*). The new group has its own tag and keys. If an earlier release already resumed an admin group from backup, use the same fresh-group procedure. An upgrade alone cannot identify which live groups came from stale backups.
   - **Display name:** if `own_name` is set, increment `own_name_counter` by `1` so peers accept the restored device's name announcement after a successful member rejoin.
3. **Initialize `node.db`** (mode `0600`, keyed with `K_node_db` when restoring into an encrypted directory, [vault.md](vault.md) §4.2) in one transaction:
   - insert `network`, `peers` (omitting any ephemeral LoRa radio-neighbor rows from older backups and any peer `net_revoked` names, and rebinding surviving QUIC peers onto the new node's primary QUIC interface, coalescing duplicates by peer id: `inviter`, a dialable address and a human name each survive from whichever row had one), `media`, `net_revoked`, and `membership` rows. Skip subscriptions and publish capabilities for archived admin conversations and member conversations that are superseded, or closed and not waiting to rejoin. Keep revocation records;
   - initialize the issuer serial floor and leave the invitation table empty;
   - if restoring an origination node (`origination == self.public`), persist a durable delegated-enrollment hold (`enrollment['delegated_enroll_paused']`). While this hold is set, the daemon refuses remote `msg-admin/1` delegated minting ([enroll.md](enroll.md) §7) so an administrator revoked after export cannot obtain a freshly origin-signed credential before missing `NetRevocation` records are synced. Local operator enrollment (`node invite` over `app.sock`) remains available. After connecting to honest peers to sync revocations and/or revoking stale administrators (`node revoke-node`), clear the hold with `node enroll resume <dir>` (`Request::ResumeDelegatedEnroll`);
   - seed `kv['reset_next_msg']` (`RESET_NEXT_MSG`) to:

     `next_msg_new = max(exported.next_msg + 1_000_000, unix_now_ms)`

     so the restored node never collides with neighbors' `seen` dedup caches or emits an `Announce` with a lower sequence number than the network already holds;
   - if `max_boot` is present, record `kv['backup_boot_floor']` = `max_boot.wrapping_add(4096)` so any newly configured radio interface starts past neighbors' remembered `(boot, window)` replay state ([link.md](link.md), Earlier boot epochs).

## 6. Live export and old-device deactivation

- **Live export (`app.sock`):** A running node daemon supports a local-only `ExportNode` request ([app.md](app.md) §6) that returns a consistent CBOR snapshot of the node's `enrollment`, `membership`, `next_msg`, and `max_boot` directly in memory (`Response::NodeSnapshot(bytes)`), avoiding any unencrypted snapshot file on disk. The application combines that with `node.key` and its sanitized `chat.db` snapshot and encrypts the `.tycus` file.
- **Old-device deactivation:** Export is non-destructive by default so users can make periodic recovery backups. When moving to a new device, users verify the restore on the new device and uninstall Tycus (or clear its app data / stop and wipe the CLI node directory) on the old device so two live copies of the same identity do not run concurrently.

## 7. Security and LoRa considerations

- **Confidentiality of the backup file:** The `.tycus` file holds `node.key`, radio medium keys, and plaintext chat history. Protection relies on Argon2id + ChaCha20-Poly1305 and the ~100-bit recovery code; unencrypted intermediate files must use mode `0600` in the app's private data directory and be deleted immediately after encryption (including on error).
- **Compromised or stolen old device:** If the old device was stolen (not merely lost or wiped), restoring the backup does not revoke the compromised `node.key` from the network. The origination node must run `revoke-node` ([enroll.md](enroll.md) §5) and re-enroll the replacement device with a fresh key instead.
- **LoRa cost:**
  - *One-hop chat:* restoring a device produces one `Announce` on reconnect and one `Knock` + `Welcome` + `Commit` per rejoining member group. Archiving an admin conversation requires no group traffic.
  - *20–50 node duty-limited mesh:* no network-wide floods beyond the single `Announce` any node restart emits; re-knocks are unicast to each group's admin and paced through `actions` like ordinary sends.
