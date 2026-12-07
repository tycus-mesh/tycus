# Local vault, unlock, and encryption at rest

How a device cryptographically protects its local node identity (`node.key`), node database (`node.db`), chat & OpenMLS database (`chat.db`), and cached media (`media_cache/`) at rest, and how passcode and OS hardware-backed biometrics unlock them.

"Must", "should" and "may" are used in their usual specification sense. Integers are big-endian. `||` is concatenation.

## 1. Model and scope

- **Cryptographic unlock, not a UI gate.** Unlocking an encrypted node directory unwraps a 256-bit `MasterKey` from `vault.meta` and derives the keys needed to decrypt `node.key`, open `node.db` and `chat.db`, and read `media_cache/`. Without the unwrapped `MasterKey`, no private key, MLS ratchet state, message history, or cached media can be read.
- **Always-on encryption at rest on mobile.** Mobile apps encrypt every new node directory from first launch (§6) using a random `MasterKey` wrapped in a silent OS hardware-backed **Device** slot. When the user enables App Lock (a Passcode, optionally paired with OS Biometrics), the **Device** slot and its OS key are deleted after durably committing the updated `vault.meta` so the OS alone can no longer unwrap `MasterKey` without user authentication.
- **Cold Lock (when App Lock is enabled).** Locking the mobile app (manually or after the configured auto-lock timeout) performs a full teardown: it stops the embedded node daemon, chat thread, Android foreground service, radio streams, and local media stream server, clears UI media caches, and zeroes `MasterKey`, all derived subkeys, and `NodeKey` from RAM. Missed messages wait on mailboxes ([mailbox.md](mailbox.md)) and in peer custody ([delivery.md](delivery.md)) until the next unlock.
- **Offline-first unlock factors (v2).** Passcode (PIN or arbitrary UTF-8 passphrase via Argon2id) and OS hardware-backed Biometrics (Android Keystore `BiometricPrompt.CryptoObject`; iOS Secure Enclave ECIES with `.biometryCurrentSet`) operate 100% offline with no external Relying Party or cloud dependency. The vault format and core engine support all three slot types (`Device`, `Passcode`, `Biometric`), while mobile currently ships always-on **Device**-slot encryption at rest; interactive App Lock, Cold Lock, and Biometric unlock UI are deferred to a follow-up (and existing `Device`-slot installs will require zero on-disk migration when App Lock is added later).
- **Wrapping boundary.** The OS keystore/keychain (and desktop file key store) only ever provides a 32-byte wrapping key (`KEK`); Rust performs all `MasterKey` wrapping and unwrapping so `MasterKey` never leaves Rust. On every platform the 32-byte wrapping key passes through Dart during slot creation and unlock (mobile OS keys and desktop file keys alike), where managed heap buffers can only be zeroed best-effort.
- **Headless CLI and OpenWrt routers.** CLI nodes remain unencrypted by default so unattended servers and OpenWrt routers reboot without interactive input. Desktop/home-server CLI builds compiled with the `at-rest` feature may opt in to passphrase encryption at rest; small-flash OpenWrt relay and router builds omit the `at-rest` feature entirely.
- **Directory artifact inventory:**
  - *Encrypted at rest under the vault:* `node.key` (§4.1), `node.db` + WAL (§4.2), `chat.db` + WAL including OpenMLS tables (§4.2), and `media_cache/blobs/*.enc` (§4.3).
  - *Already end-to-end AEAD-encrypted by network/media layers:* mailbox `blobs/` ([media.md](media.md) §5) and resumable `media_cache/tmp/dl-v2-*.enc` partial downloads.
  - *Unencrypted local metadata / runtime files:* `node.conf` (interface names, radio bindings, QUIC listen address), `vault.meta` (non-secret vault UUID, lock policy, KDF parameters, wrapped key slots), `vault.backoff` (failed-attempt counter and lockout deadline), `media_auto_download`, `chat.lock`, `app.sock` (CLI only), and `node.log` / `node.log.1`. Logs must never record passcodes, key material, loopback stream tokens, or message contents.
- **OS backup exclusion.** Mobile implementations must exclude the node data directory from OS cloud backups and device-to-device transfers (Android `android:allowBackup="false"` + `dataExtractionRules`; iOS `NSURLIsExcludedFromBackupKey`), because OS backup restore would clone `NodeId` and roll back MLS state.
- **Threat model limits.** Encryption at rest protects against offline storage extraction, forensic inspection, and locked-device access. It cannot protect against an attacker with active root, kernel, or debugger memory access while the vault is unlocked—plaintext keys, SQLCipher pages, and viewed content necessarily exist in RAM during active use. Against co-resident unprivileged malicious apps, mobile OS sandboxes block direct RAM reading while §7 hardens indirect UI/IPC observation channels; on desktop/Linux, same-user processes have weaker OS isolation and rely on process hardening (§7) and user/container separation. If a user forgets their passcode and biometrics are unavailable or invalidated, local data is unrecoverable without a `.tycus` backup ([backup.md](backup.md)). Short numeric PINs have lower entropy than passphrases and remain vulnerable to offline Argon2id cracking if an attacker extracts `vault.meta` from the filesystem; users needing resistance against offline brute force should choose a high-entropy passphrase.

## 2. Key hierarchy and domain separation

Each encrypted node directory owns a uniformly random 32-byte `MasterKey` (`MK`) and a uniformly random 16-byte `vault_id` generated at vault creation. All storage keys are derived deterministically from `MK` via **HKDF-SHA256** (RFC 5869) with `salt = vault_id`:

| Subkey | Length | HKDF `info` (ASCII) | Purpose |
|---|---:|---|---|
| `K_identity` | 32 B | `tycus-vault-v1/identity` | ChaCha20-Poly1305 wrapping of `node.key` (§4.1) |
| `K_node_db` | 32 B | `tycus-vault-v1/node-db` | SQLCipher raw 256-bit key for `node.db` (§4.2) |
| `K_chat_db` | 32 B | `tycus-vault-v1/chat-db` | SQLCipher raw 256-bit key for `chat.db` (§4.2) |
| `K_media` | 32 B | `tycus-vault-v1/media` | Root key for per-blob `media_cache/` encryption (§4.3) |
| `key_check` | 32 B | `tycus-vault-v1/check` | Non-secret commitment stored in `vault.meta` to verify unwrapped `MK` before opening SQLite |

- Rotating a passcode or adding/removing a biometric slot only re-wraps `MK` inside `vault.meta`; `node.key`, `node.db`, `chat.db`, and `media_cache/` are not re-encrypted.
- Implementations must zeroize `MK`, all derived subkeys, `NodeKey` seeds, and temporary passphrase/SQLCipher key buffers on drop (`ZeroizeOnDrop`).

## 3. Vault envelope (`vault.meta`)

`vault.meta` lives in the node's data directory (mode `0600`) and must be written atomically (write sibling temp file → `fsync` → `rename` → `fsync` parent directory).

### File header (10 bytes)

| Offset | Size | Field | Value / Notes |
|---:|---:|---|---|
| 0 | 8 | `magic` | ASCII `TYCUSVLT` (`54 59 43 55 53 56 4c 54`) |
| 8 | 1 | `version` | `0x02` (readers must explicitly recognize `0x01` and refuse it with `"vault.meta from a development build is not supported; reinstall or restore a backup"`) |
| 9 | 1 | `flags` | `0x00` (reserved; readers must refuse non-zero values) |

### CBOR body

Immediately following the 10-byte header is a single deterministic CBOR map (RFC 8949) with unsigned integer keys (maximum total file size 64 KiB; readers must refuse trailing bytes after the map):

| Key | Name | CBOR type | Required | Contents |
|---:|---|---|:-:|---|
| 0 | `vault_id` | `bytes(16)` | yes | Random vault identifier (used as HKDF salt and OS Keystore/Keychain alias namespace) |
| 1 | `cipher_suite` | `u8` | yes | `0x01` (HKDF-SHA256 + ChaCha20-Poly1305 + SQLCipher 4); readers must refuse unknown values |
| 2 | `lock_policy` | map | yes | `{ 0: timeout_s (u32), 1: hide_in_switcher (bool), 2: passcode_kind (u8: 0=none, 1=pin, 2=passphrase), 3: wipe_after_failures (optional u8) }` |
| 3 | `slots` | array of maps | yes | Non-empty list of wrapped `MK` slots (1 or 2 slots; see invariants below) |
| 4 | `key_check` | `bytes(32)` | yes | `HKDF-SHA256(MK, salt=vault_id, info="tycus-vault-v1/check")` |

- **`timeout_s`:** Auto-lock delay in seconds after the app leaves the foreground. Minimum allowed value is `60` seconds (never `0` / "lock immediately" and never "disable auto-lock"; users needing immediate lock use manual **Lock now**). Maximum is `86400` (one day); readers refuse a value outside this range. Recommended preset choices are `60`, `300` (default), `900`, and `3600`.
- **`wipe_after_failures`:** Optional threshold of consecutive failed **passcode** attempts before wiping local data (§5). When present, readers must enforce `3 <= wipe_after_failures <= 100` and refuse out-of-bounds values (preventing `0` from wiping immediately). Default is omitted (`None`).

### Key slots

Each element of `slots` is a CBOR map discriminated by key `0` (`slot_type`). Readers must refuse unknown `slot_type` or `kdf` values.

All hardware/file `key_alias` strings must follow the strict ASCII pattern `tycus.vault.<32 lowercase hex characters of vault_id>.<device|bio>.<16 lowercase random hex>` (forbidding path separators, `..`, NUL, and whitespace). Every new OS/file key receives a fresh random 16-hex suffix and creation is **create-only** (fails if the alias already exists); nothing ever replaces an existing key.

Device (type `1`) and Biometric (type `3`) slots share one platform-independent layout and AEAD wrapping:

`{ 0: slot_type (1 or 3), 1: key_alias (text), 2: os_blob (bytes, 0..=256), 3: nonce (bytes(12)), 4: wrapped_mk (bytes(48)) }`

- **AAD:** `header[0..10] || vault_id(16 B) || slot_type(1 B) || key_alias_utf8 || os_blob`.
- **Wrapping:** `wrapped_mk = ChaCha20-Poly1305-Encrypt(key = KEK_os, nonce = nonce, plaintext = MK, aad = AAD)`. Rust performs all wrapping and unwrapping and unwraps every newly created slot once before committing `vault.meta`.
- **`os_blob`** is opaque to Rust (bounds `0..=256` bytes) and holds whatever the OS key store needs to recover the 32-byte `KEK_os`; each native implementation validates its own exact length:
  - **Android Keystore (`Device` & `Biometric`):** AES-256-GCM key in the standard hardware-backed `AndroidKeyStore` (TEE; avoiding StrongBox-only quirks and small slot limits) wraps a random 32-byte `KEK_os` with `key_alias` UTF-8 bytes as GCM AAD, producing `os_blob = iv(12) || ct(32) || tag(16)` (**60 bytes**). Device keys use `setUserAuthenticationRequired(false)`; Biometric keys use `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`, `AUTH_BIOMETRIC_STRONG` with 0-second validity (`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` on API 30+; `setUserAuthenticationValidityDurationSeconds(-1)` on API 24–29), unlocked exclusively via `BiometricPrompt.CryptoObject` with `BIOMETRIC_STRONG` (never `DEVICE_CREDENTIAL`).
  - **iOS `Device` (Keychain `ThisDeviceOnly`):** random 32-byte `KEK_os` stored directly as a `kSecClassGenericPassword` item with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and `kSecAttrSynchronizable = false`; `os_blob` is **empty** (`0` bytes).
  - **iOS `Biometric` (Secure Enclave ECIES):** EC P-256 private key in Secure Enclave (`kSecAttrTokenIDSecureEnclave`) with `SecAccessControl` (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `[.privateKeyUsage, .biometryCurrentSet]`) encrypts a random 32-byte `KEK_os` via `eciesEncryptionCofactorVariableIVX963SHA256AESGCM`, producing `os_blob` of **113 bytes** (65 B uncompressed P-256 ephemeral public key + 32 B ciphertext + 16 B AES-GCM tag).
  - **Desktop file key store (`Device` only):** random 32-byte `KEK_os` stored at `<root>/.keys/<key_alias>` (parent directory mode `0700`, file mode `0600`, `O_NOFOLLOW`, create-only, outside per-profile directories so backup restore staging never carries key files); `os_blob` is **empty** (`0` bytes). Mobile builds (Android and iOS) refuse file-key-store operations.
- **Reopen check (Device slots):** After creating a new `Device` key (`createKey`), the caller immediately calls `openKey(alias, os_blob)` and verifies the returned key matches the created key in constant time before calling Rust. This proves the OS key store can reopen the key before a new vault is initialized, before a restored backup is published, or before a `Passcode` slot is dropped (disable App Lock). `Biometric` slots skip the reopen check to avoid prompting the user twice (the `Passcode` slot remains as fallback).

1. **Slot type `1` — `Device` (silent OS/file key):** Uses the unified OS slot layout above with `slot_type = 1` and a `.device.<16-hex>` alias.

2. **Slot type `2` — `Passcode` (Argon2id + ChaCha20-Poly1305):**
   - `{ 0: 2, 1: kdf (u8: 1=Argon2id v0x13), 2: m_cost_kib (u32), 3: t_cost (u32), 4: p_cost (u8), 5: salt (bytes(16)), 6: nonce (bytes(12)), 7: wrapped_mk (bytes(48)) }`
   - **Passcode encoding:** Passcodes are passed to Argon2id as verbatim UTF-8 bytes (no trimming or Unicode normalization). Implementations must refuse empty passcodes on unlock and enforce `6 <= length <= 1024` bytes (6 digits for PINs, ≥ 6 characters for passphrases) when setting a new passcode.
   - **KDF parameters:** Default parameters match [backup.md](backup.md) §2 (`m_cost_kib = 65,536`, `t_cost = 3`, `p_cost = 1`), and readers must enforce the same bounds (`16,384 <= m_cost_kib <= 262,144`, `2 <= t_cost <= 16`, `1 <= p_cost <= 4`) before running Argon2id.
   - `KEK_pass = Argon2id(passphrase_utf8, salt, m, t, p, tag_len = 32)`.
   - **AAD:** `header[0..10] || vault_id(16 B) || 0x02 (slot_type) || kdf(1 B) || m_cost_kib(4 B BE) || t_cost(4 B BE) || p_cost(1 B) || salt(16 B)`. Binding the full 10-byte header, `vault_id`, and KDF parameters prevents flag/parameter downgrade and cross-vault slot swapping.
   - `wrapped_mk = ChaCha20-Poly1305-Encrypt(key = KEK_pass, nonce = nonce, plaintext = MK, aad = AAD)`.

3. **Slot type `3` — `Biometric` (OS hardware biometric key):** Uses the unified OS slot layout above with `slot_type = 3` and a `.bio.<16-hex>` alias.

### Slot invariants and state-transition ordering

- **Cardinality:** `slots` must contain **at most one** `Device` slot, **at most one** `Passcode` slot, and **at most one** `Biometric` slot.
- **Mutual exclusion:** A `Device` slot (type `1`) and a `Passcode` slot (type `2`) must **never** coexist in the same `vault.meta`. Readers must refuse a malformed `vault.meta` that contains both.
- **Biometric requires Passcode:** A `Biometric` slot (type `3`) must only exist alongside a `Passcode` slot (type `2`), ensuring the user can always unlock if OS biometrics are invalidated by new biometric enrollment or hardware lockout.
- **Policy agreement:** `lock_policy.passcode_kind` must be `0` (`none`) if and only if `slots` contains only a `Device` slot, and `1` (`pin`) or `2` (`passphrase`) if and only if `slots` contains a `Passcode` slot.
- **Verification:** After unwrapping `MK` from any slot, the reader must verify `HKDF-SHA256(MK, vault_id, "tycus-vault-v1/check") == vault.key_check` in constant time before using `MK`.
- **Key lifecycle rules (never replace, never delete on error):**
  - Keys are **never replaced** (fresh random alias suffix + create-only) and **never deleted on any error path**. Each interrupted initialization or failed slot change may leave at most one unused key in the OS keystore (one per interrupted attempt).
  - An OS/file key is deleted **only** (a) after a `vault.meta` commit that removed its slot has returned `Ok` (using the old alias recorded in the prior metadata), or (b) on vault wipe or profile removal, using the aliases named in that directory's `vault.meta`.
  - Before returning any alias to delete, a sibling ownership scan drops any alias also named in another profile's `vault.meta`. A sibling without a `vault.meta` is skipped, and a directory with no profile registry has no siblings. When the registry or a sibling's `vault.meta` exists but cannot be read or decoded, no key is deleted: a leaked key is preferred to deleting one that may be shared. Only a confirmed absence (the lookup reports not found) lets a sibling be skipped or a directory count as having no registry; any other lookup error, or a sibling `vault.meta` that exists but is not a regular file, means no key is deleted. The registry lookup follows the same rule (only a confirmed absence means there are no siblings; a registry entry that cannot be looked up or is not a regular file, a symlink included, is an error wherever the registry is loaded), and a sibling registered at a symlinked directory is not inspected, so no key is deleted.
  - **Uncertain commit:** When writing `vault.meta` fails (as opposed to validation or wrong-passcode errors, which write nothing), the file on disk may be either the old or the new one. The session ends: Rust stops the node (the Cold Lock teardown of §6) and then returns a distinct `"commit uncertain"` error. The active vault is dropped before the vault lock is released, so a queued mutation finds no active vault instead of acting on stale metadata. The app re-inspects disk and shows the lock screen or restarts from the device key, so both Rust and UI always agree with the committed file on disk. No OS key is deleted on this path.
- **Crash-safe slot transitions:**
  - *Enabling App Lock (`Device` → `Passcode`):* Atomically commit the new `vault.meta` (containing the `Passcode` slot, without `Device`) and `fsync(data_dir)` **before** deleting the old OS `Device` key.
  - *Disabling App Lock (`Passcode` → `Device`):* Create and reopen-verify a fresh OS `Device` key, atomically commit the new `vault.meta` (containing the `Device` slot, without `Passcode`/`Biometric`), and `fsync(data_dir)` **before** deleting any old OS `Biometric` key.
  - *Enabling/disabling Biometrics:* Create a fresh OS `Biometric` key (on enable), atomically commit the updated `vault.meta`, and delete any removed old OS `Biometric` key only after commit returns `Ok`.

## 4. Encrypted storage artifacts

All vault metadata, backoff, sweep, wipe, and media-cache operations refuse a profile `data_dir` (or managed file/subdirectory inside it) that is itself a symlink; on desktop, app data directories must be real directories rather than symlinks to another volume.

### 4.1 Node identity (`node.key`)

When a node directory has a `vault.meta`, `<data>/node.key` (mode `0600`) stores a **72-byte** authenticated envelope instead of the raw 32-byte Ed25519 seed:

| Offset | Size | Field | Value / Notes |
|---:|---:|---|---|
| 0 | 8 | `magic` | ASCII `TYCUSKEY` (`54 59 43 55 53 4b 45 59`) |
| 8 | 1 | `version` | `0x01` |
| 9 | 3 | `reserved` | `0x00 0x00 0x00` (readers must refuse non-zero bytes) |
| 12 | 12 | `nonce` | 12 uniformly random bytes |
| 24 | 48 | `ciphertext` | ChaCha20-Poly1305 encryption of the 32-byte Ed25519 seed + 16-byte Poly1305 tag |

- **Key:** `K_identity` (§2).
- **AAD (28 bytes):** `header[0..12] || vault_id[0..16]`.
- Because an unencrypted `node.key` is strictly 32 bytes and an encrypted `node.key` is 72 bytes starting with `TYCUSKEY`, an unencrypted reader must refuse an encrypted `node.key` cleanly (and vice versa).

### 4.2 Databases (`node.db` and `chat.db`)

- Encrypted `node.db` and `chat.db` use **SQLCipher 4** page-level encryption (AES-256-CBC + HMAC-SHA512 per page, covering main database pages, WAL frames, and rollback journals — automatically encrypting all OpenMLS tables in `chat.db`).
- **Strict open & PRAGMA ordering:** Because SQLCipher intercepts `PRAGMA page_size` as `PRAGMA cipher_page_size` once a codec is attached, implementations must apply configuration in this exact order immediately after `sqlite3_open*`:
  1. **Apply raw 256-bit key** (`K_node_db` for `node.db`, `K_chat_db` for `chat.db`) via `sqlite3_key_v2` using a `Zeroizing` `x'<64 lowercase hex>'` buffer (avoiding `rusqlite::pragma_update`, which copies SQL strings into an unzeroized heap buffer). Using a raw 256-bit key bypasses SQLCipher's internal PBKDF2 so database open completes in < 1 ms.
  2. **Pin cipher parameters:** `PRAGMA cipher_compatibility = 4`, `PRAGMA cipher_page_size = 4096` (skipping the unencrypted OpenWrt `PAGE_SIZE = 512` pragma on encrypted `node.db`), `PRAGMA cipher_plaintext_header_size = 0`, `PRAGMA cipher_memory_security = ON`, `PRAGMA temp_store = MEMORY`, and (for `node.db`) `PRAGMA locking_mode = EXCLUSIVE` *before* any read so SQLite keeps the WAL index in heap memory and creates no `-shm` file.
  3. **Validate key immediately** on existing databases via `SELECT count(*) FROM sqlite_master` so an invalid key or corrupted header fails fast before any write or migration.
  4. **Apply durability pragmas:** `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, `PRAGMA secure_delete = ON`.
- **`sqlcipher_export` and `sqlite_sequence`:** SQLCipher's `sqlcipher_export()` copies rows into `AUTOINCREMENT` tables (such as `chat.db`'s `history` and `actions`) and then appends `sqlite_sequence` rows without clearing existing rows. After any `sqlcipher_export` targeting `chat.db`, implementations must deduplicate `sqlite_sequence` by keeping `MAX(seq)` per `name`.

### 4.3 Local media cache (`media_cache/`)

When a vault is active, `<data>/media_cache/blobs/` stores encrypted files named `v2-<cache_digest_hex>.enc` using the conversation- and descriptor-scoped cache digest in [media.md](media.md) §7 (mode `0600`) instead of plaintext media:

- **Header (36 bytes):**

| Offset | Size | Field | Value / Notes |
|---:|---:|---|---|
| 0 | 8 | `magic` | ASCII `TYCUSMED` (`54 59 43 55 53 4d 45 44`) |
| 8 | 1 | `version` | `0x01` |
| 9 | 1 | `mime_code` | `1=image/jpeg`, `2=image/webp`, `3=image/png`, `4=image/gif`, `5=audio/ogg`, `6=video/mp4`, `0=application/octet-stream` (readers must refuse unknown codes) |
| 10 | 2 | `reserved` | `0x00 0x00` (readers must refuse non-zero bytes) |
| 12 | 8 | `plaintext_len` | Original media byte length (`u64`, big-endian; must satisfy `0 < plaintext_len <= 33_554_432`) |
| 20 | 16 | `salt` | 16 uniformly random bytes |

- **Per-entry key:** `K_blob = HKDF-SHA256(K_media, salt = header.salt, info = "tycus-media-cache-v2" || cache_digest)`, using the raw 32-byte scoped digest.
- **STREAM encryption & pre-read length validation:** Uses the same 64 KiB chunked ChaCha20-Poly1305 STREAM layout as [media.md](media.md) §2 and [backup.md](backup.md) §3 (`chunk_index (8 B BE) || final_flag (1 B) || 0x00 0x00 0x00`, with AAD = exact 36-byte header). Before decrypting any byte range (including Range seeks), readers must verify `file_len == 36 + plaintext_len + 16 * ceil(plaintext_len / 65536)` so truncated or trailing-garbage files are refused even when only an early chunk is requested.
- **Zero-plaintext playback & loopback HTTP hardening:**
  - Photos (≤ 2 MiB) are decrypted into memory and never written to plaintext files on disk.
  - Videos (≤ 25 MiB) and encrypted voice notes (≤ 2 MiB) are served while unlocked via a loopback-only (`127.0.0.1:0`) HTTP Range server gated by a per-session 256-bit random path token (`http://127.0.0.1:<port>/<64-hex-token>/<64-hex-cache-digest>.{mp4,ogg,wav}`):
    - Voice notes use the loopback server (`.ogg` where native Ogg/Opus playback is supported, or `.wav` decoded in memory from Ogg/Opus on platforms without native Ogg/Opus such as iOS/macOS/Linux) because `audioplayers`' `BytesSource` writes temporary files to disk on iOS. The `.wav` route caches at most one decoded `Zeroizing<Vec<u8>>` buffer (bounded by the decode frame limit) so repeated HTTP Range requests do not re-decode, and concurrent first requests for a note decode it once; the buffer is zeroized when replaced by another note, when the media cache is cleared, and on Cold Lock after workers exit.
    - The server closes its listener and binds the same port again whenever the app returns from the background or the network changes. iOS reclaims a suspended app's listening socket without reporting an error, and every later connection is refused; the port and the session token do not change, so URLs already handed out stay valid.
    - The loopback server reads `K_media` from the single `MediaCache` holder (rather than holding a duplicate copy), compares the session token in constant time, validates the scoped digest is strictly 64 lowercase hex characters, and verifies the `Host` header matches `127.0.0.1:<port>`.
    - Send `Cache-Control: no-store, no-cache` on every response so `AVPlayer`, `ExoPlayer`, and OS HTTP caches do not persist decrypted media bytes to disk.
    - Never log the token or full stream URL; on Cold Lock, abort active HTTP connections, stop the accept loop (it polls a stop flag, so shutdown never blocks on a wake-up), wait for workers to exit, and zeroize the session token and cached WAV buffer.
    - On Android, scope cleartext HTTP permission in `network_security_config.xml` strictly to `127.0.0.1`; on iOS, set `NSAllowsLocalNetworking = true`.
  - Temporary decrypted files created solely for an explicit user **Share / Save** export (`media_cache/tmp/dec-*`, `play-*`, `.export-chat-*.enc.tmp`, restore staging directories an interrupted restore left beside the profiles (`profiles/.tycus-restore-*`), and staged incoming share files) must be swept on startup before showing the lock screen (`vault_sweep_locked`, which refuses if a node is running) and on Cold Lock. The Flutter share plugin cache (`<cacheDir>/share_plus`) must be swept on every app start, whether or not the profile is locked (finished before a lock screen is shown), and on Cold Lock. The sweep deletes every file in `media_cache/tmp` except network-encrypted `dl-v2-*.enc` partial downloads; it does not follow symlinks, so when `media_cache` or `media_cache/tmp` is a symlink that part is skipped. The startup sweep also removes leftover `vault.meta` temporary files (`.vault.meta.tmp.*`) from an interrupted write, which could otherwise keep a usable copy of a removed slot. Failing to list the data directory, to remove such a file, or to sync the data directory is an error that blocks the lock screen until a retry succeeds; the rest of the sweep is best-effort. The media cache refuses to open when `media_cache`, `media_cache/blobs` or `media_cache/tmp` is a symlink, before it creates, lists or deletes anything. The share plugin cache sweep starts at app start, including a launch that stays on Welcome because no profile exists. *Accepted gap:* on Android, a `share_plus` file copy that finishes after Cold Lock has already swept survives in `<cacheDir>/share_plus` until the next lock or app start. The same `vault_sweep_locked` run precedes every lock screen (startup, Cold Lock, and the relock after an aborted or failed unlock); it refuses a data directory that is itself a symlink, and it syncs the data directory on every run so that a retry after a failed sync still makes an earlier removal durable.

## 5. Brute-force throttling and opt-in wipe

- **Failure state (`vault.backoff`):** Separate atomic `0600` CBOR file storing `{ 0: consecutive_failures (u32), 1: locked_until_unix_s (i64) }`. Updated **before** returning a wrong-passcode error and reset to `0` on successful unlock (passcode or biometric). Only a rejected passcode (authentication failure unwrapping the `Passcode` slot) counts toward backoff and wipe; any other unlock error (KDF failure, `key_check` mismatch, malformed slot) is returned without changing `vault.backoff`.
- **Online throttling model & clock safety:** `vault.backoff` throttles interactive/online guessing (offline resistance comes from Argon2id). On read, implementations must clamp `locked_until_unix_s - unix_now_s` to at most `900` seconds (the maximum schedule step) so backward wall-clock jumps cannot cause indefinite lockout, and enforce active delays using a monotonic clock while the process remains alive. If `vault.backoff` is corrupted or unreadable, reset it conservatively to `consecutive_failures = 1` with a 30-second cooldown rather than bricking unlock.
- **Exponential backoff schedule (passcode attempts):**
  - Attempts 1–5: 0 s delay
  - Attempt 6: 30 s
  - Attempt 7: 60 s
  - Attempt 8: 300 s (5 min)
  - Attempt 9+: 900 s (15 min)
- **Biometric interaction:** OS biometric unlock remains available during an active passcode backoff timer (OS biometrics enforce their own hardware lockout), and a successful biometric unlock resets `vault.backoff` to `0`. Failed OS biometric scans **must not** increment the passcode failure or wipe counter.
- **Opt-in wipe (`lock_policy.wipe_after_failures`):**
  - Disabled by default (`None`). Supported by the vault format and core engine (`3..=100` consecutive failed **passcode** attempts), **not yet exposed in the mobile app UI** (parked for a dedicated follow-up PR with end-to-end device testing).
  - Wipe is evaluated strictly **after** incrementing `consecutive_failures` on a failed passcode verification (`consecutive_failures >= wipe_after_failures`).
  - Wipe deletion order (crypto-shred first so a crash mid-wipe cannot leave a recoverable vault, and no OS key is deleted before `vault.meta` is gone):
    1. Read the OS Keystore / Keychain (or desktop `<root>/.keys/<alias>`) key aliases named in `vault.meta` and drop those shared with another profile's `vault.meta` (§3). Nothing is deleted yet.
    2. Delete `vault.meta`, any `.vault.meta.tmp.*` an interrupted write left (it holds the wrapped `MasterKey` too) and `node.key`, then `fsync(data_dir)`.
    3. Delete everything else in the data directory (`vault.backoff`, `node.db*`, `chat.db*`, `media_cache/`, `blobs/`, `media_auto_download`, `node.conf`, `node.log*`, `chat.lock`, `app.sock`, `.vault_migrating`, temp and staging files), then `fsync(data_dir)`.
    4. Rust returns the aliases from step 1 to the caller once step 2 has succeeded, whether or not step 3 removed everything, which deletes those OS/file keys, clears any in-memory UI state, and returns to the fresh Welcome / Restore screen.

## 6. Lifecycle: Cold Lock, initialization, and backup interplay

### Cold Lock and Security Re-authentication
- Triggered by manual **Lock now**, background auto-lock timer expiry (`timeout_s`, minimum `60` s; default `300` s), an uncertain `vault.meta` commit error (§3), or process restart when a `Passcode` slot is present. After a manual **Lock now** or an uncertain-commit lock the lock screen must not start a biometric prompt on its own (the person who just locked may still be facing the device); the biometric button remains. That holds across the error screen too: a Retry after a failed sweep must not prompt on its own.
- Every background transition records both wall-clock and monotonic time. In `unlocked`, a timer fires at `timeout_s` and resume locks if elapsed ≥ `timeout_s`. In `unlocking`, a background transition (`hidden` or `paused` only — never `inactive`, so OS biometric sheets do not abort unlock) marks the pending unlock aborted; once the Rust unlock call returns, the app runs `stop()` before returning to `locked`.
- Must stop the running node (`app_core::stop()`), stop any Android foreground service, detach BLE/USB radios, shut down the loopback media server and abort active streams, clear Flutter's image cache and pop sensitive routes, sweep ephemeral temp files and `<cacheDir>/share_plus` (§4.3), and drop/zeroize `MasterKey`, derived subkeys, and `NodeKey`.
- Incoming shares and tapped notifications arriving while locked must wait until cryptographic unlock succeeds (and clean up staged share files if unlock is cancelled).
- **Re-authentication for sensitive actions:** When App Lock is enabled (a `Passcode` slot is present), the UI must require passcode or biometric verification before disabling App Lock, changing the passcode, enabling/disabling biometrics, or exporting a `.tycus` backup.

### Crash-safe encrypted profile initialization
Startup must **always** check for `<data>/.vault_migrating` before normal vault open — even when `vault.meta` is already present.

Pre-`v0.1.0-rc6` unencrypted mobile directories (containing plaintext `node.conf`, `node.key`, `node.db`, or `chat.db` without `vault.meta`) are refused rather than migrated in place; users must restore from a `.tycus` backup or enroll a fresh profile.

When initializing a fresh encrypted profile directory (without `vault.meta`, `.vault_migrating`, `node.conf`, `node.key`, `node.db`, or `chat.db`):
1. Caller generates a fresh 16-byte `vault_id` and creates + reopen-verifies a fresh OS `Device` key (`key_alias`, `os_blob`, `KEK_os`). Rust generates a fresh `MasterKey`, wraps and self-unwraps the `Device` slot, writes `<data>/.vault_migrating` (mode `0600`, CBOR recording `vault_id` and `key_alias`), `fsync`s it, and `fsync(data_dir)`.
2. Write wrapped `node.key.enc.tmp` (72 B, mode `0600`, §4.1) and staged `node.conf.enc.tmp`, and **`fsync`** each staged file.
3. **Commit point:** Write the temporary sibling `.vault.meta.tmp.*` (mode `0600`) → `fsync` it → `rename` it to `vault.meta` → `fsync(data_dir)`. If the rename fails the temporary file is removed.
4. **Idempotent finalization:**
   - If `node.key.enc.tmp` exists: `rename(node.key.enc.tmp, node.key)` → `fsync(data_dir)`.
   - If `node.conf.enc.tmp` exists: `rename(node.conf.enc.tmp, node.conf)` → `fsync(data_dir)`.
   - Unlink `.vault_migrating` → `fsync(data_dir)`.
5. **Crash recovery when `.vault_migrating` is found on startup:**
   - **Pre-commit (`vault.meta` does NOT exist):** Delete `.vault.meta.tmp.*`, `*.enc.tmp` in `data_dir`, and `.vault_migrating`, `fsync(data_dir)`, and retry cleanly with a fresh `vault_id` and `key_alias`. **Do not delete any OS key** (§3 key lifecycle rules; an interrupted attempt may leave one harmless unused key in the OS keystore).
   - **Post-commit (`vault.meta` DOES exist):** Complete Step 4 idempotently (any file already renamed has no `.enc.tmp` and is skipped), then proceed with normal encrypted startup.

### Interplay with `.tycus` backups ([backup.md](backup.md))
- The `.tycus` archive format is **unchanged** and carries no local vault keys, passcodes, or OS hardware keys.
- **Live export from an encrypted node:** `chat.db` sanitization must copy into an ephemeral encrypted database (fresh random key, using `rusqlite::backup::Backup` between encrypted connections) before stripping all OpenMLS secrets and `VACUUM`ing, and only emit plaintext SQLite via `sqlcipher_export` immediately before STREAM-encrypting into `.tycus` (deleting all temp files via a drop guard, or exporting to `:memory:` + `sqlite3_serialize` so plaintext never hits flash).
- **Restore onto an encrypted mobile install:**
  - Validate the `.tycus` archive, prepare the new vault in private staging, and publish the recovered directory at a previously unused destination as specified in §5 of [backup.md](backup.md).
  - **Mandatory defensive validation before `sqlcipher_export`:** Because SQLCipher's `sqlcipher_export()` disables `SQLITE_Defensive` and enables `SQLITE_WriteSchema`, the importer must validate the unpacked plaintext `chat.db` **before** calling `sqlcipher_export` — with `SQLITE_DBCONFIG_DEFENSIVE = true`, `PRAGMA trusted_schema = OFF`, `PRAGMA quick_check`, supported schema check, and rejection of any `trigger`, `view`, or virtual table (`CREATE VIRTUAL TABLE` / `rootpage = 0`). The schema must also hold nothing that makes SQLite call a function the archive chose: a generated column, a `DEFAULT` containing a parenthesis (any function call), an expression or partial index, an index on anything but one of the archive's own tables, and any `CHECK` other than `col = <integer>` or `col IN ('word', ...)` are refused. Table and index names are not otherwise restricted. The validating connection limits a value to 34 MiB, a statement to 16 KiB and expression depth to 32. Opening `chat.db` for use sets `PRAGMA trusted_schema = OFF`, since its schema may have come from a backup.
  - Create a fresh `Vault` (`MasterKey` + `Device` slot), write wrapped `node.key`, initialize encrypted `node.db` directly with `K_node_db`, import the validated `chat.db` into an encrypted `chat.db` via `sqlcipher_export` + `sqlite_sequence` deduplication, delete staging, and run `recover_after_import` on the encrypted `chat.db`.

## 7. Security and LoRa considerations

- **Memory hygiene & process hardening:**
  - All Rust secret key types (`MasterKey`, derived subkeys, `NodeKey`, raw passphrase buffers, temporary SQLCipher key buffers) must implement `ZeroizeOnDrop`.
  - Managed UI runtime allocations (Dart GC heap strings, decoded image buffers, and GPU textures) cannot be deterministically wiped in-process; Cold Lock guarantees that all Rust cryptographic keys and SQLCipher memory (`cipher_memory_security = ON`) are zeroized and UI caches/routes are cleared so no further decryption can occur, while full reclamation of managed/GPU buffers occurs on OS overwrite or process termination.
  - On Unix/Linux desktop and CLI builds, the process should disable core dumps (`RLIMIT_CORE = 0`) and set `PR_SET_DUMPABLE = 0` (on Linux) at startup to block crash-dump leakage and same-UID `ptrace` / `/proc/<pid>/mem` inspection. Long-lived key buffers should additionally be marked `MADV_DONTDUMP` (on Linux) and best-effort `mlock`ed where `RLIMIT_MEMLOCK` permits (never failing startup if `mlock` is refused by OS limits).
- **Biometric invalidation:** Enrolling a new OS face/fingerprint invalidates the hardware biometric key (`setInvalidatedByBiometricEnrollment(true)` / `.biometryCurrentSet`). The app detects invalidation, falls back cleanly to the Passcode slot, and lets the user re-enable biometrics after unlocking.
- **Screen capture & app-switcher privacy:**
  - On Android, `WindowManager.LayoutParams.FLAG_SECURE` must be set unconditionally on security-sensitive screens (vault unlock, passcode setup/change, backup export/restore, recovery-code display/entry, network and conversation invites, and Security settings), and app-wide whenever `hide_in_switcher` is `true` (default when App Lock is enabled), blocking Recents thumbnails across all Android API levels as well as screenshots and `MediaProjection` screen recording (in addition to `setRecentsScreenshotEnabled(false)` on API 33+).
  - On iOS, display a native blur/cover curtain on `sceneWillResignActive` whenever `hide_in_switcher` is `true` or a security-sensitive screen is active.
- **Overlay & tapjacking defense (Android):** On Android 12+ (API 31+), wherever `FLAG_SECURE` is set, also set `window.setHideOverlayWindows(true)` (declaring `android.permission.HIDE_OVERLAY_WINDOWS`) and reject obscured touches for the whole window (`filterTouchesWhenObscured`). Never whole-window on Android < 12, where benign overlays such as screen dimmers would block all touches; there, App Lock's confirmation controls reject obscured touches themselves when that UI ships.
- **Notification preview redaction:** Mobile apps must support redacting message notifications to a generic placeholder (e.g. `"New message"`, omitting sender name, group name, and message body) so co-resident Android `NotificationListenerService` apps and lock-screen onlookers cannot harvest decrypted message content. Redaction must default to enabled when App Lock is active and remain user-configurable in Settings otherwise.
- **Keyboard (IME) & accessibility hardening:**
  - Numeric PIN entry (`passcode_kind = 1`) must use an in-app keypad so PIN digits never traverse a third-party IME.
  - Passphrase (`passcode_kind = 2`), recovery-code, and chat composer fields must disable keyboard personalized learning (`enableIMEPersonalizedLearning = false`), and secret entry fields must additionally disable autocorrect and suggestions (`autocorrect = false`, `enableSuggestions = false`). Because a malicious custom IME can still ignore OS hints, users relying on passphrases should use the OS system keyboard.
  - On Android 14+ (API 34+), mark security-sensitive auth and secret screens (vault unlock, passcode setup/change, recovery-code display/entry) with `ACCESSIBILITY_DATA_SENSITIVE_YES` so unverified accessibility services cannot read secrets from the view/semantics tree. Mobile apps may also offer an opt-in setting to apply `ACCESSIBILITY_DATA_SENSITIVE_YES` to chat screens on Android 14+ (off by default to preserve screen-reader compatibility).
- **Clipboard hygiene:** Sensitive secrets copied by the user (`.tycus` recovery codes, network and conversation invites) must use platform-native sensitive clipboard flags (`ClipDescription.EXTRA_IS_SENSITIVE` on Android; `UIPasteboardOption.localOnly` with an expiration on iOS) and best-effort timed auto-clear while the app remains running: 90 seconds for a recovery code, 10 minutes for an invite.
- **LoRa cost:** Zero wire-format or protocol changes.
  - *One-hop chat:* Cold Lock stops the node; unlocking restarts it cleanly from its persisted `boot:<iface>` epoch (reattaching BLE/USB RNode when in range) with the same single `LinkHello` + `Announce` as any normal node restart.
  - *20–50 node duty-limited mesh:* No extra radio traffic beyond normal client restart; missed traffic while locked is served from group mailboxes ([mailbox.md](mailbox.md)) on reconnect.
