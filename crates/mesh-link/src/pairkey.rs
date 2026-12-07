//! The pair key (`spec/link.md`, Pair key): the 32-byte key two nodes
//! share on one medium. They derive each hop reply key from it and the
//! message digest ([`crate::auth::MessageDigest::reply_key`]).
//! Either node computes it from its own Ed25519 seed, the other's public
//! key and the medium's link key, with no exchange and no state.
//!
//! 1. Own X25519 private key: the first 32 bytes of SHA-512 of the seed
//!    ([`secret`]), clamped by X25519.
//! 2. Peer's X25519 public key: RFC 7748's birational map of its Ed25519
//!    key, u = (1 + y) / (1 − y) ([`x25519_public`]).
//! 3. The shared secret, X25519 of the two; never all zero.
//! 4. HKDF-SHA256 with the link key as salt, the shared secret as input
//!    key and info `pair-key` || lower node id || higher node id.

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize as _, Zeroizing};

use crate::PeerId;
use crate::auth::LinkKey;

/// A node's X25519 private key for pair keys: the unclamped bytes, as
/// X25519 takes them. Zeroized on drop.
#[derive(Clone)]
pub struct Secret([u8; 32]);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Step 1: the X25519 private key of the node whose Ed25519 seed is
/// `seed` (the bytes RFC 8032 clamps into the signing scalar).
pub fn secret(seed: &[u8; 32]) -> Secret {
    let h = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(seed)));
    Secret(h[..32].try_into().expect("32 of 64 bytes"))
}

/// Step 2: the X25519 public key for Ed25519 public key `ed`. `None`:
/// `ed` is no curve point (it can't have passed strict verification).
pub fn x25519_public(ed: &[u8; 32]) -> Option<[u8; 32]> {
    // Only y is read: the map ignores the sign of x.
    let mut y = *ed;
    y[31] &= 0x7f;
    Some(
        CompressedEdwardsY(y)
            .decompress()?
            .to_montgomery()
            .to_bytes(),
    )
}

/// The pair key of this node (`me`, with `own`) and node `peer` with
/// Ed25519 public key `peer_public`, on the medium keyed `link`. `None`:
/// `peer_public` is no point, or the shared secret is all zero (a key of
/// small order); such a peer is bound to nothing.
pub fn pair_key(
    own: &Secret,
    me: PeerId,
    peer: PeerId,
    peer_public: &[u8; 32],
    link: &LinkKey,
) -> Option<LinkKey> {
    let shared = Zeroizing::new(
        MontgomeryPoint(x25519_public(peer_public)?)
            .mul_clamped(own.0)
            .to_bytes(),
    );
    if *shared == [0; 32] {
        return None;
    }
    let (lo, hi) = if me.0 <= peer.0 {
        (me, peer)
    } else {
        (peer, me)
    };
    let mut info = b"pair-key".to_vec();
    info.extend_from_slice(&lo.0);
    info.extend_from_slice(&hi.0);
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(&link.0), shared.as_ref())
        .expand(&info, key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    Some(LinkKey(*key))
}

/// The node id of Ed25519 public key `public` (`spec/net.md`,
/// Identifiers): the first 16 bytes of SHA-256(`node-id` || key).
pub fn node_id(public: &[u8; 32]) -> PeerId {
    let h = Sha256::new()
        .chain_update(b"node-id")
        .chain_update(public)
        .finalize();
    PeerId(h[..16].try_into().expect("16 of 32 bytes"))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    fn node(b: u8) -> ([u8; 32], [u8; 32], PeerId) {
        let seed = [b; 32];
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        (seed, public, node_id(&public))
    }

    #[test]
    fn both_sides_get_the_same_key_and_the_medium_salts_it() {
        let (sa, pa, a) = node(0xa1);
        let (sb, pb, b) = node(0xb0);
        let (_, pc, c) = node(0xc0);
        let link = LinkKey([5; 32]);
        let ab = pair_key(&secret(&sa), a, b, &pb, &link).unwrap();
        let ba = pair_key(&secret(&sb), b, a, &pa, &link).unwrap();
        assert_eq!(ab.0, ba.0);
        let ac = pair_key(&secret(&sa), a, c, &pc, &link).unwrap();
        assert_ne!(ab.0, ac.0);
        let other_medium = pair_key(&secret(&sa), a, b, &pb, &LinkKey([6; 32])).unwrap();
        assert_ne!(ab.0, other_medium.0);
    }

    #[test]
    fn the_map_matches_ed25519_dalek() {
        let (_, pa, _) = node(0xa1);
        let k = ed25519_dalek::VerifyingKey::from_bytes(&pa).unwrap();
        assert_eq!(x25519_public(&pa), Some(k.to_montgomery().to_bytes()));
    }

    #[test]
    fn a_small_order_key_binds_nothing() {
        let (sa, _, a) = node(0xa1);
        // The identity point (y = 1): u = 0, and the shared secret is 0.
        let mut identity = [0; 32];
        identity[0] = 1;
        let k = pair_key(
            &secret(&sa),
            a,
            PeerId([1; 16]),
            &identity,
            &LinkKey([5; 32]),
        );
        assert!(k.is_none());
    }
}
