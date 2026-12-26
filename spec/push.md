# Push notifications

An optional push relay wakes sleeping iOS clients via Apple Push Notification service (APNs) without learning message plaintext, sender or recipient identities, group tags, or home server identities.

"Must", "should" and "may" are used in their usual specification sense.

## 1. Goals & privacy

- **Zero metadata on the relay.** The push relay must never receive or store message plaintext, node IDs, group tags, MLS state, or home server identities. For each registered device it stores only an opaque random `push_id`, `SHA-256(auth_token)`, the APNs device token, a `sandbox` flag, and registration/activity timestamps (`created_at`, `last_used_at`).
- **Fixed generic alert.** Every APNs push sent by the relay carries a fixed, caller-independent payload:
  ```json
  {"aps":{"alert":{"title":"Tycus","body":"New message"},"sound":"default","content-available":1}}
  ```
  with `apns-collapse-id: tycus-msg`, `apns-push-type: alert`, and `apns-priority: 10`. Multiple pending messages collapse into a single notification on the device and wake the app in the background (`content-available: 1`) so it can reconnect to its home server and pull ciphertext over Tycus.
- **No caller-supplied content.** Callers on `/v1/notify/{push_id}` cannot inject alert text, badges, custom keys, or headers into the APNs request. Any request body is discarded (and rejected if larger than 256 bytes).
- **Optional and self-hostable.** Push notifications are opt-in. The hosted relay serves official App Store / TestFlight builds signed for the official bundle ID (`com.circuitdojo.tycus`). Operators who self-sign iOS builds under their own Apple Developer team may run their own `tycus-push` relay with their own APNs `.p8` key and bundle ID (`--apns-topic`), and point their app at that relay's base URL.

## 2. Relay HTTP API

The relay listens on HTTP (typically bound to localhost or a private jail address behind a TLS-terminating reverse proxy such as Caddy) and exposes four routes. All JSON responses use `Content-Type: application/json`.

### `GET /healthz`

Liveness check. Returns `200 OK` with `Content-Type: text/plain; charset=utf-8` and body `ok\n`.

### `POST /v1/register`

Registers an iOS device's APNs token and mints a fresh capability pair (`push_id`, `auth_token`).

- **Body limit:** 1024 bytes. Requests with `Content-Length > 1024` or a body exceeding 1024 bytes must be rejected with `413 Payload Too Large`.
- **Request JSON:**
  ```json
  {
    "apns_token": "<hex>",
    "sandbox": false
  }
  ```
  - `apns_token` (required string): ASCII hexadecimal characters only (`0-9`, `a-f`, `A-F`), even length, 64 to 256 hex characters inclusive (32 to 128 bytes; Apple APNs tokens are 32 bytes / 64 hex chars). Normalized to lowercase hex before storage.
  - `sandbox` (optional boolean, default `false`): when `true`, notifications for this registration target `api.sandbox.push.apple.com`; when `false`, `api.push.apple.com`.
  - Malformed JSON or an invalid `apns_token` returns `400 Bad Request`.
- **Deduplication:** Within the same database transaction, the relay deletes any prior registration matching `(apns_token, sandbox)` before inserting the new row, so re-registering a device rotates its capability and leaves no orphaned rows.
- **Response (`200 OK`):**
  ```json
  {
    "push_id": "<32 lowercase hex chars (16 random bytes)>",
    "push_url": "<public_url>/v1/notify/<push_id>",
    "auth_token": "<64 lowercase hex chars (32 random bytes)>"
  }
  ```
  The relay stores only `SHA-256(auth_token)` (SHA-256 over the UTF-8 bytes of the 64-character hex string) and never stores or logs `auth_token` in plaintext.

### `DELETE /v1/register/{push_id}`

Deletes an existing device registration.

- **Body limit:** 256 bytes (`413 Payload Too Large` if exceeded); body content is ignored.
- **Rate limiting (per-IP):** Shares the per-IP limit with `POST /v1/notify/{push_id}` (20 requests/second, burst 60; §4), checked before database lookup. Exceeding the limit returns `429 Too Many Requests` with `Retry-After`.
- **Authentication:** Requires `Authorization: Bearer <auth_token>`. Missing or malformed `Authorization` headers return `401 Unauthorized`.
- **Lookup and verification:**
  - If `push_id` is not a valid 32-character lowercase hex string or does not exist in the store, return `404 Not Found`.
  - Compute `SHA-256(auth_token)` and compare against the stored `token_hash` in constant time (`subtle::ConstantTimeEq`). On mismatch, return `401 Unauthorized`.
- **Response:** Deletes the row and returns `204 No Content`.

### `POST /v1/notify/{push_id}`

Triggers a generic APNs notification for the device registered under `push_id`. Called by a Tycus home server.

- **Body limit:** 256 bytes. Requests with `Content-Length > 256` or a body exceeding 256 bytes must be rejected with `413 Payload Too Large`. The body content is ignored and never forwarded to APNs.
- **Rate limiting (per-IP):** Checked before database lookup (§4). Exceeding the limit returns `429 Too Many Requests` with a `Retry-After` header (integer seconds, ≥ 1).
- **Authentication & lookup:**
  - Requires `Authorization: Bearer <auth_token>`; missing or malformed `Authorization` headers return `401 Unauthorized`.
  - Look up `push_id`. If `push_id` is invalid or absent from the store (never registered, deleted, evicted after APNs `410`, or swept after 30 days idle), return `410 Gone` so the home server drops the stale registration.
  - Compare `SHA-256(auth_token)` with the stored `token_hash` in constant time. On mismatch, return `401 Unauthorized`.
- **Rate limiting (per-device):** Checked after authentication succeeds (§4). Exceeding the burst/refill limit returns `429 Too Many Requests` with `Retry-After`.
- **Delivery:** Sends the fixed APNs request (§3) and maps the APNs outcome to an HTTP status code (`204`, `410`, `429`, or `502`).

### Status codes

| Status | Meaning |
|---|---|
| `200 OK` | `GET /healthz` healthy, or `POST /v1/register` succeeded |
| `204 No Content` | `DELETE /v1/register/{push_id}` deleted, or `POST /v1/notify/{push_id}` accepted by APNs |
| `400 Bad Request` | Malformed JSON or invalid `apns_token` on `POST /v1/register` |
| `401 Unauthorized` | Missing, malformed, or mismatched `Authorization: Bearer <auth_token>` |
| `404 Not Found` | Unknown route, or unknown `push_id` on `DELETE /v1/register/{push_id}` |
| `405 Method Not Allowed` | Unsupported HTTP method on a known route |
| `408 Request Timeout` | Client stalled while transmitting request headers or body |
| `410 Gone` | Unknown, deleted, idle-swept, or APNs-invalidated `push_id` on `POST /v1/notify/{push_id}`; home server must delete its stored registration |
| `413 Payload Too Large` | Request body exceeds 1024 bytes (`/v1/register`) or 256 bytes (`/v1/notify`) |
| `429 Too Many Requests` | Relay per-IP or per-device rate limit exceeded, or APNs returned `429`; includes `Retry-After` when generated by the relay |
| `502 Bad Gateway` | Upstream APNs transport error, timeout, or non-terminal 4xx/5xx error (registration is retained) |

## 3. APNs delivery & auto-cleanup

- **Provider JWT (ES256):** The relay loads an Apple `.p8` PKCS#8 ECDSA P-256 private key along with the 10-character Apple Key ID (`kid`) and 10-character Apple Team ID (`iss`). It signs a compact JWS (`alg: "ES256"`, `kid: <key_id>`) with claims `{"iss": "<team_id>", "iat": <unix_seconds>}` using raw 64-byte `r || s` ECDSA P-256 SHA-256 signatures and unpadded base64url encoding.
- **JWT caching:** Signed provider tokens are cached in memory for 50 minutes (Apple permits tokens up to 60 minutes old and rejects overly frequent rotation with `TooManyProviderTokenUpdates`). If APNs responds with `403 ExpiredProviderToken`, the relay invalidates the cached JWT so the next attempt signs a fresh one.
- **HTTP/2 transport:** Requests are sent over persistent TLS HTTP/2 (`h2`) connections to:
  - Production (`sandbox == false`): `https://api.push.apple.com/3/device/{apns_token}`
  - Sandbox (`sandbox == true`): `https://api.sandbox.push.apple.com/3/device/{apns_token}`
- **APNs request headers:**
  - `authorization: bearer <jwt>`
  - `apns-topic: <configured bundle id>` (default `com.circuitdojo.tycus`)
  - `apns-push-type: alert`
  - `apns-priority: 10`
  - `apns-collapse-id: tycus-msg`
  - `content-type: application/json`
- **APNs response handling:**
  - `200 OK`: update `last_used_at` in SQLite and return `204 No Content`.
  - `410` (e.g. `Unregistered`), or `400` with JSON reason `BadDeviceToken` or `DeviceTokenNotForTopic`: immediately delete the row from SQLite and return `410 Gone`.
  - `429`: return `429 Too Many Requests` (retain row).
  - Any other status or transport/timeout failure: return `502 Bad Gateway` (retain row).
- **30-day idle sweep:** A periodic background task (running hourly) deletes all rows whose `last_used_at` is older than 30 days (`2_592_000` seconds). Subsequent notifications for swept `push_id` values return `410 Gone`.

## 4. Abuse prevention

- **Capability gating:** Every registration has a fresh 128-bit random `push_id` and 256-bit random `auth_token`. Only `SHA-256(auth_token)` is stored, and verification uses constant-time comparison (`subtle`). Neither `auth_token` nor raw `apns_token` may be written to logs; operational logs may include only a truncated `push_id` prefix.
- **Per-device rate limit (`/v1/notify/{push_id}`):** Enforced per `push_id` after authentication:
  - Token bucket: refill 1 token/second (3600 requests/hour sustained), burst capacity 20.
  - On denial, return `429 Too Many Requests` with `Retry-After` set to the ceiling wait time in seconds (≥ 1).
- **Per-IP rate limits:**
  - `POST /v1/register`: 60 requests/hour (burst 20).
  - `POST /v1/notify/{push_id}` and `DELETE /v1/register/{push_id}`: 50 requests/second (burst 200).
  - On denial, return `429 Too Many Requests` with `Retry-After` (≥ 1).
- **Client IP determination:** By default, per-IP limits key on the canonicalized TCP peer socket IP. When deployed behind a trusted local reverse proxy (e.g. Caddy on loopback or a jail IP), the operator may configure `--trust-proxy-header <HEADER>` (such as `X-Real-IP`) to extract the client IP from only the last occurrence of that header and only its rightmost comma-separated token (canonicalized), falling back directly to the peer socket IP if absent or unparseable. Proxy headers must never be trusted unless explicitly configured.
- **Bounded memory:** In-memory rate-limiter maps periodically prune idle buckets and enforce a hard entry cap so unique-IP floods cannot exhaust relay memory.
- **No custom payloads:** Enforcing the 256-byte limit and fixed APNs body prevents the relay from being abused as a spam or arbitrary-content notification proxy.

## 5. Home server registration (`msg-push/1`)

Home servers (`tycus-node`) do not talk to APNs directly. Instead, an iOS client registers with the push relay (`POST /v1/register`), receives `(push_url, auth_token)`, and registers that capability with its home server over the existing authenticated QUIC connection using dedicated ALPN `msg-push/1`.

- **Authentication:** The home server identifies the calling device from the QUIC connection's Tycus node credential (`NodeId`); a node may register or unregister push delivery only for itself.
- **Operations:**
  - `Register { push_url, auth_token, tags }`: stores or replaces the device's push target and the list of group tags whose deliveries should trigger a push. Before storing or dialing `push_url`, the home server enforces an SSRF guard: `https://` scheme only, public routable destination IPs (rejecting loopback, RFC 1918 private, link-local, ULA, and multicast addresses after DNS resolution), and no credentialed URLs.
  - `Unregister`: deletes the calling node's stored push registration on the home server.
- **Triggering:** When a message arrives for a group tag watched by a registered device (or a non-mailbox unicast message targets a registered device), the home server sends `POST <push_url>` with `Authorization: Bearer <auth_token>` and an empty body, keeping at most one POST in flight per device and immediately dispatching a follow-up if more messages arrive while a POST is in flight. Foreground presentation suppression is handled by the iOS client.
- **Cleanup:** If the push relay responds with `410 Gone`, or if the device's node is revoked from the network (`RevokeNode`), the home server immediately deletes that device's push registration.
