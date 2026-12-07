//! Link authentication: a truncated HMAC-SHA256 tag after every datagram
//! frame (and every stream record), keyed by the link's key.
//!
//! - **Scope of a key.** Everyone who may exchange frames on one medium
//!   shares its key: a frame can list several receivers, and each must be
//!   able to check it. It keeps outsiders off the link. It does not tell
//!   key holders apart: a member can forge another member's frames. What a
//!   message may do is decided above, by source signatures and
//!   capabilities.
//! - **Where keys come from** is the driver's business (static
//!   configuration for now).
//! - **No replay protection.** A recorded frame still verifies. Replayed
//!   data is absorbed by reassembly and the network layer's dedup; a
//!   replayed ACK or NACK names one transfer (sender, boot epoch,
//!   sequence number) and is ignored once that transfer is over.

use anyhow::{Result, ensure};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize as _;

/// A link's shared authentication key. Zeroized on drop.
#[derive(Clone)]
pub struct LinkKey(pub [u8; 32]);

impl Drop for LinkKey {
    fn drop(&mut self) {
        self.0.zeroize();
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

/// Append the first `len` bytes of HMAC-SHA256 over `frame`.
pub fn seal(key: &LinkKey, len: TagLen, mut frame: Vec<u8>) -> Vec<u8> {
    let tag = mac(key, &frame).finalize().into_bytes();
    frame.extend_from_slice(&tag[..len.0]);
    frame
}

/// Check and strip the tag. `None`: too short, or the tag is wrong.
pub fn open<'a>(key: &LinkKey, len: TagLen, sealed: &'a [u8]) -> Option<&'a [u8]> {
    let (frame, tag) = sealed.split_at_checked(sealed.len().checked_sub(len.0)?)?;
    mac(key, frame).verify_truncated_left(tag).ok()?;
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: LinkKey = LinkKey([7; 32]);
    const TAG: TagLen = TagLen::RADIO;

    #[test]
    fn roundtrip_and_every_single_bit_flip_fails() {
        let sealed = seal(&KEY, TAG, b"frame bytes".to_vec());
        assert_eq!(sealed.len(), 11 + TAG.bytes());
        assert_eq!(open(&KEY, TAG, &sealed), Some(&b"frame bytes"[..]));
        for bit in 0..sealed.len() * 8 {
            let mut bad = sealed.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(open(&KEY, TAG, &bad), None, "bit {bit}");
        }
    }

    #[test]
    fn wrong_key_short_input_and_other_lengths() {
        let sealed = seal(&KEY, TAG, b"x".to_vec());
        assert_eq!(open(&LinkKey([8; 32]), TAG, &sealed), None);
        assert_eq!(open(&KEY, TAG, &sealed[..TAG.bytes() - 1]), None);
        // An empty frame under a valid tag is still a valid seal.
        let empty = seal(&KEY, TAG, Vec::new());
        assert_eq!(open(&KEY, TAG, &empty), Some(&[][..]));
        for n in [8, 16, 32] {
            let len = TagLen::new(n).unwrap();
            let sealed = seal(&KEY, len, b"x".to_vec());
            assert_eq!(sealed.len(), 1 + n);
            assert_eq!(open(&KEY, len, &sealed), Some(&b"x"[..]));
        }
    }

    #[test]
    fn there_is_no_short_or_oversized_tag() {
        assert!(TagLen::new(0).is_err());
        assert!(TagLen::new(1).is_err());
        assert!(TagLen::new(7).is_err());
        assert!(TagLen::new(33).is_err());
    }
}
