//! Library-agnostic MLS member API used by every scenario and measurement.
//!
//! Both backends (OpenMLS, mls-rs) implement [`MlsMember`]. All values crossing
//! this boundary are serialized `MLSMessage` bytes (RFC 9420 §6), so the sizes
//! measured here are the sizes that go on the wire.

use std::fmt;

pub use anyhow::{Error, Result, anyhow, bail, ensure};

/// What an opaque blob on the wire is. Used by the store, the network and the
/// measurement report. Never derived from decrypting anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MessageKind {
    KeyPackage,
    Welcome,
    Commit,
    Application,
    RatchetTree,
    /// Signed GroupInfo with `external_pub`, published so others can join by
    /// external commit.
    GroupInfo,
}

impl MessageKind {
    pub const ALL: [MessageKind; 6] = [
        MessageKind::KeyPackage,
        MessageKind::Welcome,
        MessageKind::Commit,
        MessageKind::Application,
        MessageKind::RatchetTree,
        MessageKind::GroupInfo,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            MessageKind::KeyPackage => "key_package",
            MessageKind::Welcome => "welcome",
            MessageKind::Commit => "commit",
            MessageKind::Application => "application",
            MessageKind::RatchetTree => "ratchet_tree",
            MessageKind::GroupInfo => "group_info",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| anyhow!("unknown message kind {s:?}"))
    }
}

impl fmt::Display for MessageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Output of any operation that changes group membership or keys.
///
/// The creator holds a *pending* commit until it calls
/// [`MlsMember::merge_pending`] (the ordering authority accepted it) or
/// [`MlsMember::discard_pending`] (it lost a race).
#[derive(Clone, Debug)]
pub struct CommitOut {
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Processed {
    Application(Vec<u8>),
    /// A commit from another member was merged; the group is now at `epoch`.
    CommitMerged {
        epoch: u64,
    },
}

/// Ciphersuite under test. Both share AES-128-GCM / SHA-256 / Ed25519, so the
/// difference between them is the KEM alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Suite {
    /// 0x0001 MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    #[default]
    Classic,
    /// 0x004F MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 (IETF draft)
    HybridPq,
}

impl Suite {
    pub fn as_str(self) -> &'static str {
        match self {
            Suite::Classic => "x25519",
            Suite::HybridPq => "mlkem768x25519",
        }
    }
}

/// Group-level knobs that affect wire size or epoch tolerance.
#[derive(Clone, Debug)]
pub struct GroupCfg {
    /// Embed the ratchet tree in the Welcome (vs. delivering it out of band).
    pub ratchet_tree_in_welcome: bool,
    /// How many past epochs' secrets to keep for decrypting late messages.
    pub max_past_epochs: usize,
    /// Encrypt handshake (commit) messages as PrivateMessage. When false they
    /// go out as PublicMessage, which exposes the sender and proposal contents
    /// to relays. (Group id and epoch are cleartext in both.)
    pub encrypt_handshake: bool,
    pub suite: Suite,
}

impl Default for GroupCfg {
    fn default() -> Self {
        Self {
            ratchet_tree_in_welcome: true,
            max_past_epochs: 2,
            encrypt_handshake: true,
            suite: Suite::Classic,
        }
    }
}

/// One MLS client in one group.
///
/// Every method that consumes or produces messages uses serialized
/// `MLSMessage` bytes.
pub trait MlsMember {
    fn name(&self) -> &str;
    /// A fresh single-use KeyPackage, serialized as an `MLSMessage`.
    fn key_package(&mut self) -> Result<Vec<u8>>;
    fn create_group(&mut self, group_id: &[u8]) -> Result<()>;
    /// Stage a commit adding `key_packages`, without an UpdatePath. Leaves a
    /// pending commit.
    fn add(&mut self, key_packages: &[Vec<u8>]) -> Result<CommitOut>;
    /// Stage a commit removing the members whose basic-credential identity is
    /// in `names`. Leaves a pending commit.
    fn remove(&mut self, names: &[&str]) -> Result<CommitOut>;
    /// Stage a commit that only refreshes this member's own leaf (forces an
    /// UpdatePath). Leaves a pending commit.
    fn self_update(&mut self) -> Result<CommitOut>;
    fn has_pending(&self) -> bool;
    /// Apply the pending commit (the ordering authority accepted it).
    fn merge_pending(&mut self) -> Result<()>;
    /// Drop the pending commit (another commit won the epoch).
    fn discard_pending(&mut self) -> Result<()>;
    fn join(&mut self, welcome: &[u8], ratchet_tree: Option<&[u8]>) -> Result<()>;
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>>;
    /// Process a commit or application message from another member.
    fn process(&mut self, msg: &[u8]) -> Result<Processed>;
    fn in_group(&self) -> bool;
    fn epoch(&self) -> u64;
    /// RFC 9420 epoch_authenticator. Members that agree on the group state
    /// have identical values; a fork shows up as a mismatch at the same epoch.
    fn epoch_authenticator(&self) -> Vec<u8>;
    /// Identities of current members, sorted.
    fn roster(&self) -> Vec<String>;
    /// Serialized ratchet tree of the current epoch, for out-of-band delivery
    /// to joiners when it is not embedded in the Welcome.
    fn export_tree(&self) -> Result<Vec<u8>>;
    /// Signed GroupInfo for the current epoch, including `external_pub` so a
    /// non-member can join by external commit. The ratchet tree is embedded
    /// when `GroupCfg::ratchet_tree_in_welcome` is set.
    fn group_info(&self) -> Result<Vec<u8>>;
    /// Join the group described by `group_info` by external commit, replacing
    /// any local state for a group (e.g. a losing fork). If the target tree
    /// still holds a leaf with our signature key, the commit removes it
    /// (RFC 9420 §12.4.3.2 resync). The commit is merged locally and returned
    /// for broadcast.
    fn join_external(&mut self, group_info: &[u8], ratchet_tree: Option<&[u8]>) -> Result<Vec<u8>>;
}

pub trait MlsBackend: 'static {
    type Member: MlsMember;
    const NAME: &'static str;
    /// Smallest `GroupCfg::max_past_epochs` the backend can honour.
    const MIN_PAST_EPOCHS: usize = 0;
    fn supports(suite: Suite) -> bool;
    fn new_member(name: &str, cfg: &GroupCfg) -> Result<Self::Member>;
}

/// Short fixed-width group id. Everything that touches LoRa uses 8 bytes.
pub fn group_id(label: &str) -> Vec<u8> {
    let mut id = [0u8; 8];
    for (i, b) in label.bytes().enumerate() {
        id[i % 8] ^= b.rotate_left((i / 8) as u32);
    }
    id.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_roundtrip() {
        for k in MessageKind::ALL {
            assert_eq!(MessageKind::parse(k.as_str()).unwrap(), k);
        }
    }

    #[test]
    fn group_id_is_8_bytes() {
        assert_eq!(group_id("a-much-longer-label-than-eight").len(), 8);
        assert_ne!(group_id("one"), group_id("two"));
    }
}
