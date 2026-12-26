# Export compliance record (iOS / App Store Connect)

> **Not legal advice.** This file tracks the facts of Tycus's cryptography and the compliance checklist for App Store Connect / TestFlight distribution so the question is answered once and not re-litigated per release.

## Cryptography shipped in Tycus

Tycus uses standard, published cryptographic primitives — it is **not** "no encryption" or "authentication-only":

- **Transport (QUIC / TLS 1.3):** `rustls` / `quinn` with Ed25519 self-signed peer identities, hybrid X25519 / ML-KEM-768 key exchange, and TLS 1.3 AEAD.
- **End-to-end group messaging (MLS):** RFC 9420 Messaging Layer Security (`openmls`) over X25519 / Ed25519 / post-quantum hybrid ciphersuite with AEAD record protection (`spec/mls.md`).
- **Encrypted media blobs:** chunked ChaCha20-Poly1305 STREAM encryption (`spec/media.md`).
- **Encryption at rest:** always-on Device-slot local vault (`spec/vault.md` v2) using SQLCipher (Apple CommonCrypto on iOS), HKDF-SHA256, and ChaCha20-Poly1305.
- **Identity backups:** Argon2id + ChaCha20-Poly1305 encrypted `.tycus` archives (`spec/backup.md`).
- **Optional LoRa link framing:** zero-overhead Synthetic-IV (SIV) authenticated encryption using HKDF-SHA256, IETF ChaCha20, and HMAC-SHA256 (`spec/link.md` v2).

## EAR §742.15(b) publicly available open-source encryption

Under 15 CFR §734.3(b)(3), §734.7(b), and §742.15(b) (as amended March 29, 2021), publicly available open-source encryption source code using standard/published cryptography — and its corresponding compiled object code (such as the iOS IPA) — is released from EAR encryption controls once published publicly online without login. Email notification to BIS/NSA under §742.15(b)(2) is required only for *non-standard cryptography* (proprietary or unpublished algorithms per 15 CFR §772.1).

### Checklist

- [x] **Public source URL:** Published publicly at `https://github.com/tycus-mesh/tycus` without login (2026-12-06); each released binary's corresponding source snapshot is published there alongside its release tag.
- [x] **No non-standard cryptography:** All shipped primitives and protocols above use published NIST/IETF standards and published constructions (no proprietary or unpublished cryptography under 15 CFR §772.1, so no §742.15(b)(2) BIS/NSA email notification is required).
- [x] **France (ANSSI) decision:** France is excluded from **App Store** territory availability (*Pricing and Availability → Countries or Regions*) unless and until a French ANSSI encryption declaration is filed. *(Note: Apple's TestFlight has no country/region availability filter — file an ANSSI declaration before broadly distributing to testers in France, or restrict TestFlight access to invite-only groups outside France.)*
- [x] **Update `app/ios/Runner/Info.plist`:** Set:
  ```xml
  <key>ITSAppUsesNonExemptEncryption</key>
  <false/>
  ```
  *(Revisit before enabling France on the App Store or introducing any non-standard cryptography.)*

## Record

- **Status:** Complete for non-France distribution (`ITSAppUsesNonExemptEncryption = false` set for `v0.2.0-beta.5`+)
- **Public repo URL:** `https://github.com/tycus-mesh/tycus`
- **Public publication date:** 2026-12-06
- **France distribution:** Excluded on App Store (*Pricing and Availability*); note TestFlight has no per-country toggle (ANSSI declaration required before enabling France)
