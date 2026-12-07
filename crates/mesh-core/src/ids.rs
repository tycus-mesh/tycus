//! Identities. Node and group routing identities are independent of link
//! addresses and of MLS secrets.

use std::fmt;

use sha2::{Digest, Sha256};

/// SHA-256 over `parts`, truncated or extended to `N` bytes.
///
/// Each part is preceded by its length (u32 big-endian), so the split of
/// the input into parts is part of the hash: `["ab", "c"]` and `["a", "bc"]`
/// differ. For `N <= 32` the result is the first `N` bytes of
/// `SHA-256(len(p0) || p0 || len(p1) || p1 || ...)`. For `N > 32`, block
/// `i` (32 bytes each, the last truncated) is
/// `SHA-256(i as u32 BE || len(p0) || p0 || ...)`.
pub fn hash<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    fn absorb(h: &mut Sha256, parts: &[&[u8]]) {
        for p in parts {
            let len = u32::try_from(p.len()).expect("hash part longer than u32::MAX bytes");
            h.update(len.to_be_bytes());
            h.update(p);
        }
    }
    let mut out = [0u8; N];
    if N <= 32 {
        let mut h = Sha256::new();
        absorb(&mut h, parts);
        out.copy_from_slice(&h.finalize()[..N]);
    } else {
        for (i, block) in out.chunks_mut(32).enumerate() {
            let mut h = Sha256::new();
            h.update(
                u32::try_from(i)
                    .expect("hash output too long")
                    .to_be_bytes(),
            );
            absorb(&mut h, parts);
            block.copy_from_slice(&h.finalize()[..block.len()]);
        }
    }
    out
}

macro_rules! id {
    ($name:ident, $n:expr) => {
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        pub struct $name(pub [u8; $n]);
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for b in &self.0[..4] {
                    write!(f, "{b:02x}")?;
                }
                Ok(())
            }
        }
        /// A CBOR byte string of exactly its length.
        #[cfg(feature = "cbor")]
        impl<C> minicbor::Encode<C> for $name {
            fn encode<W: minicbor::encode::Write>(
                &self,
                e: &mut minicbor::Encoder<W>,
                _: &mut C,
            ) -> Result<(), minicbor::encode::Error<W::Error>> {
                e.bytes(&self.0)?.ok()
            }
        }
        #[cfg(feature = "cbor")]
        impl<'b, C> minicbor::Decode<'b, C> for $name {
            fn decode(
                d: &mut minicbor::Decoder<'b>,
                _: &mut C,
            ) -> Result<Self, minicbor::decode::Error> {
                let b = d.bytes()?;
                b.try_into().map($name).map_err(|_| {
                    minicbor::decode::Error::message(concat!(
                        stringify!($name),
                        " of another length"
                    ))
                })
            }
        }
    };
}

id!(NodeId, 16);
id!(GroupTag, 16);
id!(MsgId, 8);

/// A message's identity for dedup: message ids are only unique per
/// source, so one source can never claim (and suppress) another's id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MsgKey {
    pub src: NodeId,
    pub id: MsgId,
}

impl NodeId {
    /// Stand-in for the hash of a node's public key.
    pub fn from_name(name: &str) -> Self {
        Self(hash(&[b"node", name.as_bytes()]))
    }
}

impl GroupTag {
    /// H(admin public key || nonce): a distribution target, unrelated to the
    /// MLS group id or any MLS secret.
    pub fn derive(admin_pub: &[u8; 32], nonce: u32) -> Self {
        Self(hash(&[b"group", admin_pub, &nonce.to_be_bytes()]))
    }
}

/// Stand-in for an Ed25519 public key derived from the node id
/// (simulator only): the id itself, then 16 hashed bytes, so the modelled
/// crypto maps the key back to the id (`msg::Modelled::node_id_of`).
#[cfg(feature = "modelled")]
pub fn public_key(node: NodeId) -> [u8; 32] {
    let mut k = [0; 32];
    k[..16].copy_from_slice(&node.0);
    k[16..].copy_from_slice(&hash::<16>(&[b"pub", &node.0]));
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_boundaries_are_hashed() {
        let a: [u8; 32] = hash(&[b"ab", b"c"]);
        let b: [u8; 32] = hash(&[b"a", b"bc"]);
        let c: [u8; 32] = hash(&[b"abc"]);
        let d: [u8; 32] = hash(&[b"abc", b""]);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
        assert_ne!(c, d);
    }

    #[test]
    fn deterministic_and_input_sensitive() {
        assert_eq!(hash::<8>(&[b"x", b"y"]), hash::<8>(&[b"x", b"y"]));
        assert_ne!(hash::<8>(&[b"x", b"y"]), hash::<8>(&[b"x", b"z"]));
    }

    #[test]
    fn short_outputs_are_sha256_prefixes() {
        // SHA-256(00000003 "abc"), computed independently of `hash`.
        let full: [u8; 32] = Sha256::digest([&3u32.to_be_bytes()[..], b"abc"].concat()).into();
        assert_eq!(hash::<32>(&[b"abc"]), full);
        assert_eq!(hash::<16>(&[b"abc"])[..], full[..16]);
        assert_eq!(hash::<8>(&[b"abc"])[..], full[..8]);
        assert_eq!(hash::<4>(&[b"abc"])[..], full[..4]);
    }

    #[test]
    fn long_outputs_use_counter_blocks() {
        let input = [&3u32.to_be_bytes()[..], b"abc"].concat();
        let block =
            |i: u32| -> [u8; 32] { Sha256::digest([&i.to_be_bytes()[..], &input].concat()).into() };
        let out = hash::<48>(&[b"abc"]);
        assert_eq!(out[..32], block(0));
        assert_eq!(out[32..], block(1)[..16]);
        assert_ne!(out[..16], out[32..]);
        let out64 = hash::<64>(&[b"abc"]);
        assert_eq!(out64[..48], out[..]);
    }
}
