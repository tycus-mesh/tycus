//! Key access for the chat layer. In R2 the MLS signing key is the node's
//! own Ed25519 key and the MLS credential names the NodeId, so peers check
//! `NodeId == H(leaf key)` and the MLS sender is the node TLS proved. All
//! access goes through [`ChatIdentity`] so a separate MLS key (with a
//! signed binding) can replace this without touching the rest of `chat`.

use identity::NodeKey;
use mesh_core::NodeId;
use openmls::prelude::{BasicCredential, CredentialWithKey, SignatureScheme};
use openmls_traits::signatures::{Signer, SignerError};

pub trait ChatIdentity {
    fn node_id(&self) -> NodeId;
    /// The Ed25519 public key MLS leaves carry.
    fn public(&self) -> [u8; 32];
    fn sign(&self, msg: &[u8]) -> [u8; 64];
}

impl ChatIdentity for NodeKey {
    fn node_id(&self) -> NodeId {
        NodeId(NodeKey::node_id(self))
    }
    fn public(&self) -> [u8; 32] {
        NodeKey::public(self)
    }
    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        NodeKey::sign(self, msg)
    }
}

/// OpenMLS signer over a [`ChatIdentity`] (the key never leaves it).
pub struct MlsSigner<'a, I: ChatIdentity + ?Sized>(pub &'a I);

impl<I: ChatIdentity + ?Sized> Signer for MlsSigner<'_, I> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Ok(self.0.sign(payload).to_vec())
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

pub fn credential<I: ChatIdentity + ?Sized>(id: &I) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(id.node_id().0.to_vec()).into(),
        signature_key: id.public().to_vec().into(),
    }
}

/// The node an MLS leaf belongs to, if its credential and key agree:
/// the credential names a NodeId, and that NodeId must be H(leaf key).
pub fn leaf_node_id(
    credential: &openmls::prelude::Credential,
    signature_key: &[u8],
) -> Option<NodeId> {
    let named: [u8; 16] = BasicCredential::try_from(credential.clone())
        .ok()?
        .identity()
        .try_into()
        .ok()?;
    let key: [u8; 32] = signature_key.try_into().ok()?;
    (identity::node_id_of(&key) == named).then_some(NodeId(named))
}
