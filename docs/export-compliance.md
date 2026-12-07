# Export compliance record (iOS / App Store Connect)

> **Not legal advice.** This file tracks the facts of Tycus's cryptography and the compliance checklist for App Store Connect / TestFlight distribution so the question is answered once and not re-litigated per release.

## Cryptography shipped in Tycus

Tycus uses standard, published cryptographic primitives — it is **not** "no encryption" or "authentication-only":

- **Transport (QUIC / TLS 1.3):** `rustls` / `quinn` with Ed25519 self-signed peer identities, hybrid X25519 / ML-KEM-768 key exchange, and TLS 1.3 AEAD.
- **End-to-end group messaging (MLS):** RFC 9420 Messaging Layer Security (`openmls`) over X25519 / Ed25519 / post-quantum hybrid ciphersuite with AEAD record protection (`spec/mls.md`).
- **Encrypted media blobs:** chunked ChaCha20-Poly1305 STREAM encryption (`spec/media.md`).
- **Encryption at rest:** always-on Device-slot local vault (`spec/vault.md` v2) using SQLCipher (Apple CommonCrypto on iOS), HKDF-SHA256, and ChaCha20-Poly1305.
- **Identity backups:** Argon2id + ChaCha20-Poly1305 encrypted `.tycus` archives (`spec/backup.md`).
- **Optional LoRa link framing:** symmetric link key / authenticated framing (`spec/link.md`).

## Recommended path: EAR §742.15(b) publicly available open-source encryption

Under 15 CFR §742.15(b), publicly available encryption source code (and corresponding compiled object code such as the iOS IPA) is released from EAR encryption controls once the one-time public URL notification has been sent.

### Checklist before setting `ITSAppUsesNonExemptEncryption = false`

- [ ] **Public source URL:** Confirm the Tycus repository is publicly accessible without login.
- [ ] **BIS + NSA URL notification email:** Send the one-time publicly available encryption source code notification email with the public repository URL to:
  - `crypt@bis.doc.gov`
  - `enc@nsa.gov`
  *(Record date sent and URL below.)*
- [ ] **France (ANSSI) decision:** App Store Connect asks whether encryption apps are distributed in France. Either:
  - exclude France from initial TestFlight / App Store territory availability, **or**
  - file the French ANSSI encryption declaration before enabling France.
- [ ] **Update `app/ios/Runner/Info.plist`:** Once the steps above are confirmed, add:
  ```xml
  <key>ITSAppUsesNonExemptEncryption</key>
  <false/>
  ```
  *(Until this key is added, App Store Connect prompts per build in the web UI — never set `<false/>` before confirming the prerequisites above.)*

## Record

- **Status:** Pending BIS/NSA URL notification and France decision
- **Public repo URL notified:** *(TBD)*
- **Notification date:** *(TBD)*
- **France distribution:** *(TBD)*
