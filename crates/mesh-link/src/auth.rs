//! Link authenticated encryption (wire format v2): a truncated HMAC-SHA256
//! tag after every datagram frame, combined with zero-overhead Synthetic-IV
//! (SIV) ChaCha20 encryption keyed by the medium's link key (`spec/link.md`).
//!
//! - **Scope of a key.** Everyone who may exchange frames on one medium shares
//!   its `link_key`: a frame can list several receivers, and each must be able
//!   to decrypt and check it. Outsiders without `link_key` see bytes
//!   indistinguishable from uniform random (length and timing aside). Insiders
//!   holding `link_key` can decrypt outer frames and forge link-keyed frames;
//!   `Probe`, `Pong`, and `Reply` frames authenticate their plaintext with a
//!   peer-specific `pair_key` or `reply_key`. What a message may do is decided
//!   above, by source signatures and capabilities.
//! - **Zero overhead on air.** `tag = HMAC-SHA256(auth_key, frame)[..tag_len]`
//!   serves as the synthetic IV (`nonce = SHA-256("tycus-link-nonce-v2" || tag)[..12]`)
//!   for IETF ChaCha20 (counter 0) under `enc_key = HKDF-SHA256(salt =
//!   "tycus-link-enc-v2", ikm = link_key, info = "key")`. The transmitted unit
//!   is `ciphertext || tag`.
//! - **Deterministic SIV.** Exact retransmissions of identical plaintext frames
//!   produce identical ciphertexts; any change in the frame changes `tag` and
//!   therefore uses a fresh keystream.
//! - **No replay protection.** A recorded frame still verifies. Replayed data
//!   is absorbed by reassembly and the network layer's dedup; a replayed ACK or
//!   NACK names one transfer (sender, boot epoch, sequence number) and is
//!   ignored once that transfer is over.

use anyhow::{Result, ensure};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize as _;

const ENC_SALT: &[u8] = b"tycus-link-enc-v2";
const ENC_INFO: &[u8] = b"key";
const NONCE_DOMAIN: &[u8] = b"tycus-link-nonce-v2";

/// A link's shared key. Zeroized on drop.
#[derive(Clone)]
pub struct LinkKey(pub [u8; 32]);

impl Drop for LinkKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Outer SIV encryption key derived from a medium's [`LinkKey`]. Zeroized on drop.
#[derive(Clone)]
pub struct EncKey([u8; 32]);

impl Drop for EncKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl EncKey {
    /// Derive the 32-byte ChaCha20 encryption key from a medium's `link_key`:
    /// `HKDF-SHA256(salt = b"tycus-link-enc-v2", ikm = link_key, info = b"key")`.
    pub fn derive(link_key: &LinkKey) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(ENC_SALT), &link_key.0);
        let mut okm = [0u8; 32];
        hk.expand(ENC_INFO, &mut okm)
            .expect("32-byte HKDF-SHA256 output is valid");
        Self(okm)
    }
}

/// Digest of the complete network message as fragmented on the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageDigest([u8; 32]);

impl MessageDigest {
    pub fn of(message: &[u8]) -> Self {
        Self(Sha256::digest(message).into())
    }

    /// The key for a content-bound custody receipt (spec/link.md, Reply).
    pub fn reply_key(self, pair: &LinkKey) -> LinkKey {
        let mut mac = mac(pair, b"tycus-radio-reply-v2");
        mac.update(&self.0);
        LinkKey(mac.finalize().into_bytes().into())
    }
}

/// How many bytes of the HMAC a link carries: 8 to 32 (64-bit minimum).
/// There is no "no tag": an unauthenticated link is not a configuration of this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TagLen(usize);

impl TagLen {
    /// Tag length on radio links.
    pub const RADIO: TagLen = TagLen(8);

    pub fn new(bytes: usize) -> Result<Self> {
        ensure!(
            (8..=32).contains(&bytes),
            "link tag of {bytes} bytes (must be 8 to 32)"
        );
        Ok(Self(bytes))
    }

    pub fn bytes(self) -> usize {
        self.0
    }
}

fn mac(key: &LinkKey, frame: &[u8]) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(&key.0).expect("HMAC takes any key length");
    m.update(frame);
    m
}

fn derive_nonce(tag: &[u8]) -> [u8; 12] {
    let mut h = Sha256::new();
    h.update(NONCE_DOMAIN);
    h.update(tag);
    let digest = h.finalize();
    digest[..12].try_into().expect("12 bytes")
}

fn apply_keystream(enc_key: &EncKey, tag: &[u8], buf: &mut [u8]) {
    let nonce = derive_nonce(tag);
    let mut cipher = ChaCha20::new((&enc_key.0).into(), (&nonce).into());
    cipher.apply_keystream(buf);
}

/// Compute the `len`-byte HMAC-SHA256 tag over `frame` under `auth_key`,
/// encrypt `frame` with IETF ChaCha20 (counter 0) under `(enc_key(link_key),
/// nonce(tag))`, and return `ciphertext || tag`.
pub fn seal_with(
    link_key: &LinkKey,
    auth_key: &LinkKey,
    len: TagLen,
    mut frame: Vec<u8>,
) -> Vec<u8> {
    let full_tag = mac(auth_key, &frame).finalize().into_bytes();
    let tag = &full_tag[..len.0];
    let enc_key = EncKey::derive(link_key);
    apply_keystream(&enc_key, tag, &mut frame);
    frame.extend_from_slice(tag);
    frame
}

/// Seal `frame` using `link_key` for both outer SIV encryption and HMAC
/// authentication (`Data`, `Ack`, `Nack`).
pub fn seal(link_key: &LinkKey, len: TagLen, frame: Vec<u8>) -> Vec<u8> {
    seal_with(link_key, link_key, len, frame)
}

/// Split `unit` into `(ciphertext, tag)` and decrypt `ciphertext` under
/// `link_key` and `nonce(tag)` to recover candidate plaintext `frame_bytes`
/// alongside the trailing `len`-byte tag.
///
/// **Unauthenticated:** callers MUST verify the tag with [`verify_tag`]
/// under the frame's authentication key before accepting or mutating any state.
pub fn decrypt_unverified<'a>(
    link_key: &LinkKey,
    len: TagLen,
    unit: &'a [u8],
) -> Option<(Vec<u8>, &'a [u8])> {
    let (ciphertext, tag) = unit.split_at_checked(unit.len().checked_sub(len.0)?)?;
    let mut frame = ciphertext.to_vec();
    let enc_key = EncKey::derive(link_key);
    apply_keystream(&enc_key, tag, &mut frame);
    Some((frame, tag))
}

/// Verify `tag` (of length `len`) in constant time against
/// `HMAC-SHA256(auth_key, frame)[..len]`.
pub fn verify_tag(auth_key: &LinkKey, len: TagLen, frame: &[u8], tag: &[u8]) -> bool {
    tag.len() == len.0 && mac(auth_key, frame).verify_truncated_left(tag).is_ok()
}

/// Decrypt `sealed` under the medium's `link_key` and verify its `len`-byte
/// tag under `auth_key` in constant time. `None`: too short, or tag mismatch.
pub fn open_with(
    link_key: &LinkKey,
    auth_key: &LinkKey,
    len: TagLen,
    sealed: &[u8],
) -> Option<Vec<u8>> {
    let (frame, tag) = decrypt_unverified(link_key, len, sealed)?;
    verify_tag(auth_key, len, &frame, tag).then_some(frame)
}

/// Decrypt and verify `sealed` using `link_key` for both outer SIV encryption
/// and HMAC authentication (`Data`, `Ack`, `Nack`). `None`: too short, or tag
/// mismatch.
pub fn open(link_key: &LinkKey, len: TagLen, sealed: &[u8]) -> Option<Vec<u8>> {
    open_with(link_key, link_key, len, sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: LinkKey = LinkKey([7; 32]);
    const AUTH_KEY: LinkKey = LinkKey([0x42; 32]);
    const TAG: TagLen = TagLen::RADIO;

    #[test]
    fn roundtrip_and_every_single_bit_flip_fails() {
        let plain = b"frame bytes";
        let sealed = seal(&KEY, TAG, plain.to_vec());
        assert_eq!(sealed.len(), plain.len() + TAG.bytes());
        assert_ne!(&sealed[..plain.len()], plain, "plaintext must be encrypted");
        assert_eq!(open(&KEY, TAG, &sealed), Some(plain.to_vec()));
        for bit in 0..sealed.len() * 8 {
            let mut bad = sealed.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(open(&KEY, TAG, &bad), None, "bit {bit}");
        }
    }

    #[test]
    fn separate_medium_and_auth_keys_roundtrip_and_reject_mismatches() {
        let plain = b"reply or probe frame";
        let sealed = seal_with(&KEY, &AUTH_KEY, TAG, plain.to_vec());
        assert_eq!(sealed.len(), plain.len() + TAG.bytes());
        assert_ne!(&sealed[..plain.len()], plain);
        assert_eq!(
            open_with(&KEY, &AUTH_KEY, TAG, &sealed),
            Some(plain.to_vec())
        );
        // Wrong medium key fails even with right auth key.
        assert_eq!(open_with(&LinkKey([8; 32]), &AUTH_KEY, TAG, &sealed), None);
        // Wrong auth key fails even with right medium key.
        assert_eq!(open_with(&KEY, &KEY, TAG, &sealed), None);
        assert_eq!(open_with(&KEY, &LinkKey([9; 32]), TAG, &sealed), None);
        // Every single bit flip fails under seal_with/open_with as well.
        for bit in 0..sealed.len() * 8 {
            let mut bad = sealed.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(open_with(&KEY, &AUTH_KEY, TAG, &bad), None, "bit {bit}");
        }
    }

    #[test]
    fn siv_non_malleability_and_keystream_freshness() {
        let a = seal(&KEY, TAG, b"same prefix, msg A".to_vec());
        let b = seal(&KEY, TAG, b"same prefix, msg B".to_vec());
        // Different messages with an identical prefix must not share keystream
        // (ciphertext prefix differs because the tag-derived nonce differs).
        assert_ne!(&a[..12], &b[..12]);
        // Exact retransmission produces identical ciphertext || tag under SIV.
        assert_eq!(a, seal(&KEY, TAG, b"same prefix, msg A".to_vec()));
        // Swapping tag from `b` onto `a`'s ciphertext must fail verification.
        let mut spliced = a[..a.len() - TAG.bytes()].to_vec();
        spliced.extend_from_slice(&b[b.len() - TAG.bytes()..]);
        assert_eq!(open(&KEY, TAG, &spliced), None);
        // Truncating or extending ciphertext fails verification.
        assert_eq!(open(&KEY, TAG, &a[1..]), None);
        let mut extended = a.clone();
        extended.insert(0, 0x00);
        assert_eq!(open(&KEY, TAG, &extended), None);
    }

    #[test]
    fn wrong_key_short_input_and_other_lengths() {
        let sealed = seal(&KEY, TAG, b"x".to_vec());
        assert_eq!(open(&LinkKey([8; 32]), TAG, &sealed), None);
        assert_eq!(open(&KEY, TAG, &sealed[..TAG.bytes() - 1]), None);
        // An empty frame under a valid tag is still a valid seal.
        let empty = seal(&KEY, TAG, Vec::new());
        assert_eq!(open(&KEY, TAG, &empty), Some(Vec::new()));
        for n in [8, 16, 32] {
            let len = TagLen::new(n).unwrap();
            let sealed = seal(&KEY, len, b"x".to_vec());
            assert_eq!(sealed.len(), 1 + n);
            assert_eq!(open(&KEY, len, &sealed), Some(b"x".to_vec()));
        }
    }

    #[test]
    fn there_is_no_short_or_oversized_tag() {
        assert!(TagLen::new(0).is_err());
        assert!(TagLen::new(1).is_err());
        assert!(TagLen::new(7).is_err());
        assert!(TagLen::new(33).is_err());
    }

    #[test]
    fn verify_tag_rejects_wrong_tag_length() {
        let frame = b"hello";
        let sealed = seal(&KEY, TAG, frame.to_vec());
        let tag = &sealed[frame.len()..];
        assert!(verify_tag(&KEY, TAG, frame, tag));
        assert!(!verify_tag(&KEY, TAG, frame, &[]));
        assert!(!verify_tag(&KEY, TAG, frame, &tag[..7]));
    }
}
