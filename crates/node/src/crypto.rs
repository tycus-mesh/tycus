//! Real Ed25519 signatures for the core: the node's key signs, and
//! `NodeId`s are derived from public keys the same way as for TLS pinning.

use identity::NodeKey;
use mesh_core::ids::NodeId;
use mesh_core::msg::{Crypto, PUB_LEN, SIG_LEN, Signer};

/// Ed25519 verification; `NodeId` = identity's hash of the public key.
pub struct Ed25519;

impl Crypto for Ed25519 {
    fn verify(
        &self,
        public: &[u8; PUB_LEN],
        domain: &[u8],
        fields: &[u8],
        sig: &[u8; SIG_LEN],
    ) -> bool {
        let mut msg = Vec::with_capacity(domain.len() + fields.len());
        msg.extend_from_slice(domain);
        msg.extend_from_slice(fields);
        identity::verify(public, &msg, sig)
    }

    fn node_id_of(&self, public: &[u8; PUB_LEN]) -> NodeId {
        NodeId(identity::node_id_of(public))
    }
}

/// The node's key as a core signer.
pub struct KeySigner<'a>(pub &'a NodeKey);

impl Signer for KeySigner<'_> {
    fn public(&self) -> [u8; PUB_LEN] {
        self.0.public()
    }

    fn sign(&self, domain: &[u8], fields: &[u8]) -> [u8; SIG_LEN] {
        let mut msg = Vec::with_capacity(domain.len() + fields.len());
        msg.extend_from_slice(domain);
        msg.extend_from_slice(fields);
        self.0.sign(&msg)
    }
}

/// A node's `NodeId` in the core's type.
pub fn node_id(key: &NodeKey) -> NodeId {
    NodeId(key.node_id())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::ids::{GroupTag, MsgId};
    use mesh_core::msg::{Capability, Dest, Kind, NetMessage, Revocation, Right, SourceAuth};

    fn signed(publisher: &NodeKey, admin: &NodeKey) -> (NetMessage, GroupTag) {
        let a = KeySigner(admin);
        let cap = Capability::issue_with(&a, 1, node_id(publisher), Right::Publish, 1);
        let tag = cap.tag();
        let mut m = NetMessage {
            id: MsgId([1; 8]),
            kind: Kind::Data,
            src: node_id(publisher),
            dest: Dest::Group(tag),
            hop_limit: 8,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 1000,
            priority: 0,
            cap: Some(cap),
            cap_ref: None,
            payload: b"ciphertext".to_vec(),
            auth: None,
        };
        let s = KeySigner(publisher);
        m.auth = Some(SourceAuth {
            public: s.public(),
            sig: s.sign(b"msg", &m.source_fields()),
        });
        (m, tag)
    }

    #[test]
    fn real_signatures_roundtrip_and_verify() {
        let (p, admin) = (NodeKey::generate(), NodeKey::generate());
        let (m, tag) = signed(&p, &admin);
        let d = NetMessage::decode(&m.encode().unwrap(), &Ed25519).unwrap();
        assert_eq!(d, m);
        assert!(d.verify_source(&Ed25519));
        let c = d.cap.as_ref().unwrap();
        assert!(c.valid_with(&Ed25519, tag, node_id(&p), Right::Publish));
        let r = Revocation::issue_with(&KeySigner(&admin), 1, node_id(&p), &[Right::Publish], 1);
        assert!(r.valid_with(&Ed25519, tag));
        let not_admin =
            Revocation::issue_with(&KeySigner(&p), 1, node_id(&p), &[Right::Publish], 1);
        assert!(
            !not_admin.valid_with(&Ed25519, tag),
            "only the admin's key defines the group"
        );
    }

    #[test]
    fn forged_source_or_tampering_is_rejected() {
        let (p, admin, mallory) = (
            NodeKey::generate(),
            NodeKey::generate(),
            NodeKey::generate(),
        );
        let (m, _) = signed(&p, &admin);
        // Claiming another src with our own key: the key doesn't hash to src.
        let mut forged = m.clone();
        forged.src = node_id(&mallory);
        assert!(!forged.verify_source(&Ed25519));
        // Changing the payload breaks the signature.
        let mut tampered = m.clone();
        tampered.payload[0] ^= 1;
        assert!(!tampered.verify_source(&Ed25519));
        // Forwarding changes (hops, cap -> reference) don't.
        let mut fwd = m.clone();
        fwd.hops = 3;
        fwd.cap_ref = Some(fwd.cap.take().unwrap().reference());
        let d = NetMessage::decode(&fwd.encode().unwrap(), &Ed25519).unwrap();
        assert!(d.verify_source(&Ed25519));
    }
}
