//! What the chat layer puts inside network payloads, the plaintext of its
//! application messages, and the offer that invites a node into a
//! conversation (spec/mls.md §3–§5).
//!
//! Envelope:
//! - Bootstrap (`Knock`, `Welcome`, `WelcomeOob`, `TreeChunk`, by unicast): `[type 1][tag 16][body]`
//! - Group (`Commit`, `App`, `Proposal`, on `Dest::Group(tag)`):
//!   `[type 1][mls_body]` — the group tag is carried by the network destination
//!   (saving 16 B) and MLS 1.0 `PublicMessage`/`PrivateMessage` headers carry
//!   only `[wf 1][epoch varint]` instead of the redundant 29-byte version,
//!   wire_format, group_id and 8-byte epoch (saving 26–27 B losslessly).
//!
//! The network doesn't read payloads, so [`Envelope::decode_for`] binds each
//! envelope type strictly to its transport path (unicast vs group).

use anyhow::{Result, bail, ensure};
use hmac::{Hmac, Mac};
use mesh_core::msg::{CAP_LEN, Capability};
use mesh_core::node::MAX_ROOTS;
use mesh_core::{GroupTag, NodeId};
use sha2::Sha256;

pub const KNOCK: u8 = 1;
pub const WELCOME: u8 = 2;
pub const COMMIT: u8 = 3;
pub const APP: u8 = 4;
pub const PROPOSAL: u8 = 5;
pub const WELCOME_OOB: u8 = 6;
pub const TREE_CHUNK: u8 = 7;
pub const MIGRATE_OFFER: u8 = 8;
pub const UPDATE_PROPOSAL: u8 = 9;
pub const COMMIT_BUNDLE: u8 = 10;
pub const KNOCK_REFUSED: u8 = 11;

/// Maximum `Update` proposals carried in a single `CommitBundle` (spec/mls.md §3).
pub const MAX_BUNDLED_PROPOSALS: usize = 16;
/// The most any group type allows a member's decompressed `Update` proposal
/// (MLS `PrivateMessage`) to be. An envelope doesn't say its group's type, so
/// this bounds parsing; the group's own limit is checked where the group is
/// known ([`GroupType::max_update_proposal_bytes`]; spec/mls.md §1, §6).
pub const MAX_UPDATE_PROPOSAL_BYTES: usize = 2560;

/// A group's type, fixed when it is created (spec/mls.md §1). The numbers are
/// Tycus's own, on the wire and in `chat.db`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum GroupType {
    #[default]
    Classic = 0,
    PostQuantum = 1,
}

impl GroupType {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Self::Classic),
            1 => Ok(Self::PostQuantum),
            _ => bail!("unknown group type {b}: this build may be too old for it"),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::PostQuantum => "post-quantum",
        }
    }
}

/// Maximum ciphertext bytes carried by a single `TreeChunk` envelope
/// (53 B header + 16,000 B slice = 16,053 B <= `MAX_UNICAST` 16,384 B).
pub const MAX_TREE_CHUNK: usize = 16_000;
/// Maximum `TreeChunk` envelopes for one out-of-band ratchet tree
/// (32 × 16,000 B = 512,000 B, bounding joiner staging state).
pub const MAX_TREE_CHUNKS: u16 = 32;
/// Minimum ciphertext length of an AEAD-encrypted ratchet tree (1 B + 16 B GCM tag).
pub const MIN_TREE_CIPHER_LEN: u32 = 17;

/// `Body::KnockRefused` reason: the group has no room for a new member.
pub const KNOCK_REFUSED_FULL: u8 = 1;
/// Format of `Body::MigrateOffer` and `Plain::Migrated` (spec/mls.md §3–§5).
/// `0x01` had no group type.
pub const MIGRATE_FORMAT: u8 = 0x02;
/// Voluntary handoff from the current admin.
pub const MIGRATE_REASON_ADMIN_HANDOFF: u8 = 0;
/// Active member re-homing after a lost admin.
pub const MIGRATE_REASON_ADMIN_LOST: u8 = 1;
/// Restored admin re-homing an archived conversation after `.tycus` restore.
pub const MIGRATE_REASON_BACKUP_RESTORE: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// A node asks the admin to add it: proof that it holds the admin's
    /// offer, and its KeyPackage.
    Knock {
        proof: [u8; 32],
        key_package: Vec<u8>,
    },
    /// The admin's answer: where the group's tree is rooted, the group's
    /// mailboxes, the network capabilities to subscribe and publish, and
    /// the MLS Welcome (with inline `ratchet_tree` extension).
    Welcome {
        roots: Vec<NodeId>,
        mailboxes: Vec<NodeId>,
        subscribe: Box<Capability>,
        publish: Box<Capability>,
        welcome: Vec<u8>,
    },
    /// The admin's answer when an inline Welcome would exceed `MAX_UNICAST`:
    /// carries a tree-less MLS Welcome plus metadata for the encrypted
    /// `TreeChunk`s that deliver the ratchet tree out of band (spec/mls.md §3).
    WelcomeOob {
        roots: Vec<NodeId>,
        mailboxes: Vec<NodeId>,
        subscribe: Box<Capability>,
        publish: Box<Capability>,
        tree_hash: [u8; 32],
        chunk_count: u16,
        tree_cipher_len: u32,
        welcome: Vec<u8>,
    },
    /// One slice of an AEAD-encrypted ratchet tree for a `WelcomeOob`
    /// (spec/mls.md §3).
    TreeChunk {
        tree_hash: [u8; 32],
        chunk_idx: u16,
        chunk_count: u16,
        data: Vec<u8>,
    },
    Commit {
        msg: Vec<u8>,
    },
    App {
        msg: Vec<u8>,
    },
    /// A member's Remove proposal for its own leaf.
    Proposal {
        msg: Vec<u8>,
    },
    /// Unicast re-home invitation from a group's admin (e.g. after a `.tycus`
    /// backup restore) naming the replacement group and a per-member offer
    /// secret (spec/mls.md §3, §5). `Envelope.tag` carries `old_tag`.
    MigrateOffer {
        new_tag: GroupTag,
        secret: [u8; 16],
        reason: u8,
        /// The new group's type.
        group_type: GroupType,
    },
    /// Unicast self-`Update` proposal from an active member to the group's
    /// admin (spec/mls.md §3, §6).
    UpdateProposal {
        msg: Vec<u8>,
    },
    /// Admin's atomic group `Commit` bundled with the exact member `Update`
    /// proposals it references (spec/mls.md §3, §6).
    CommitBundle {
        proposals: Vec<Vec<u8>>,
        commit: Vec<u8>,
    },
    /// The admin's answer to a valid Knock it can't admit now: `reason` is
    /// [`KNOCK_REFUSED_FULL`] (spec/mls.md §5, A full group).
    KnockRefused {
        reason: u8,
    },
}

impl Body {
    pub fn kind(&self) -> u8 {
        match self {
            Body::Knock { .. } => KNOCK,
            Body::Welcome { .. } => WELCOME,
            Body::WelcomeOob { .. } => WELCOME_OOB,
            Body::TreeChunk { .. } => TREE_CHUNK,
            Body::Commit { .. } => COMMIT,
            Body::App { .. } => APP,
            Body::Proposal { .. } => PROPOSAL,
            Body::MigrateOffer { .. } => MIGRATE_OFFER,
            Body::UpdateProposal { .. } => UPDATE_PROPOSAL,
            Body::CommitBundle { .. } => COMMIT_BUNDLE,
            Body::KnockRefused { .. } => KNOCK_REFUSED,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub tag: GroupTag,
    pub body: Body,
}

/// Validate a wire-encoded mailbox list: at most [`crate::app::MAX_GROUP_MAILBOXES`]
/// distinct node ids (spec/mls.md §3, §4).
pub fn validate_wire_mailboxes(mailboxes: &[NodeId]) -> Result<()> {
    ensure!(
        mailboxes.len() <= crate::app::MAX_GROUP_MAILBOXES,
        "a group may list at most {} mailboxes (got {})",
        crate::app::MAX_GROUP_MAILBOXES,
        mailboxes.len()
    );
    for (i, &mb) in mailboxes.iter().enumerate() {
        ensure!(
            !mailboxes[..i].contains(&mb),
            "duplicate mailbox node id in group mailbox list"
        );
    }
    Ok(())
}

/// A count byte, then that many node ids.
fn put_ids(v: &mut Vec<u8>, ids: &[NodeId]) -> Result<()> {
    v.push(u8::try_from(ids.len()).map_err(|_| anyhow::anyhow!("over 255 node ids"))?);
    for n in ids {
        v.extend_from_slice(&n.0);
    }
    Ok(())
}

/// Reads from the front of a byte slice, refusing to run short.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.0.len() >= n, "short envelope");
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn ids(&mut self) -> Result<Vec<NodeId>> {
        let k = self.take(1)?[0] as usize;
        self.take(16 * k)?
            .chunks_exact(16)
            .map(|c| Ok(NodeId(c.try_into()?)))
            .collect()
    }

    /// The rest, which must not be empty (an `MLSMessage`).
    fn rest(self) -> Result<Vec<u8>> {
        ensure!(!self.0.is_empty(), "short envelope");
        Ok(self.0.to_vec())
    }
}

/// MLS 1.0 protocol version bytes.
const MLS10: [u8; 2] = [0x00, 0x01];
/// MLS wire formats compressed in group envelopes (PublicMessage, PrivateMessage).
const WF_RAW: u8 = 0;
const WF_PUBLIC: u8 = 1;
const WF_PRIVATE: u8 = 2;

/// Encode `v` as canonical unsigned LEB128.
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

/// Decode canonical unsigned LEB128 from `b`, returning `(value, bytes_read)`.
fn take_varint(b: &[u8]) -> Result<(u64, usize)> {
    let mut v = 0u64;
    for (i, &byte) in b.iter().enumerate() {
        ensure!(i < 10, "varint too long");
        ensure!(i != 9 || byte <= 1, "varint overflow");
        // Reject non-minimal trailing zero byte.
        ensure!(i == 0 || byte != 0, "non-canonical varint");
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((v, i + 1));
        }
    }
    bail!("truncated varint")
}

/// Losslessly compress an MLS 1.0 `PublicMessage`/`PrivateMessage` belonging
/// to `tag`: strips `[ver=0x0001][wf=0x0001|0x0002][gid_len=16][tag 16][epoch 8]`
/// (29 B) into `[wf 1][varint epoch]` (2–3 B typical), falling back to
/// `[0x00][raw]` for any other byte sequence.
fn compress_mls(msg: &[u8], tag: GroupTag, out: &mut Vec<u8>) {
    if msg.len() >= 29
        && msg[0..2] == MLS10
        && msg[2] == 0
        && (msg[3] == WF_PUBLIC || msg[3] == WF_PRIVATE)
        && msg[4] == 16
        && msg[5..21] == tag.0
    {
        let epoch = u64::from_be_bytes(msg[21..29].try_into().expect("8 bytes"));
        out.push(msg[3]);
        put_varint(out, epoch);
        out.extend_from_slice(&msg[29..]);
    } else {
        out.push(WF_RAW);
        out.extend_from_slice(msg);
    }
}

fn decompress_mls(b: &[u8], tag: GroupTag) -> Result<Vec<u8>> {
    ensure!(!b.is_empty(), "short envelope");
    match b[0] {
        WF_RAW => {
            ensure!(b.len() > 1, "short envelope");
            Ok(b[1..].to_vec())
        }
        wf @ (WF_PUBLIC | WF_PRIVATE) => {
            let (epoch, n) = take_varint(&b[1..])?;
            let rest = &b[1 + n..];
            let mut out = Vec::with_capacity(29 + rest.len());
            out.extend_from_slice(&MLS10);
            out.push(0);
            out.push(wf);
            out.push(16);
            out.extend_from_slice(&tag.0);
            out.extend_from_slice(&epoch.to_be_bytes());
            out.extend_from_slice(rest);
            Ok(out)
        }
        other => bail!("unknown MLS compression tag {other}"),
    }
}

fn validate_oob_meta(chunk_count: u16, tree_cipher_len: u32) -> Result<()> {
    ensure!(
        (1..=MAX_TREE_CHUNKS).contains(&chunk_count),
        "OOB tree chunk count {chunk_count} out of range 1..={MAX_TREE_CHUNKS}"
    );
    ensure!(
        tree_cipher_len >= MIN_TREE_CIPHER_LEN,
        "OOB tree ciphertext too short ({tree_cipher_len} B)"
    );
    ensure!(
        tree_cipher_len >= u32::from(chunk_count),
        "OOB tree ciphertext ({tree_cipher_len} B) shorter than chunk count {chunk_count}"
    );
    let max_len = u32::from(chunk_count) * (MAX_TREE_CHUNK as u32);
    ensure!(
        tree_cipher_len <= max_len,
        "OOB tree ciphertext ({tree_cipher_len} B) exceeds {chunk_count} chunks (max {max_len} B)"
    );
    Ok(())
}

impl Envelope {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut v = vec![self.body.kind()];
        match &self.body {
            Body::Knock { proof, key_package } => {
                v.extend_from_slice(&self.tag.0);
                v.extend_from_slice(proof);
                v.extend_from_slice(key_package);
            }
            Body::Welcome {
                roots,
                mailboxes,
                subscribe,
                publish,
                welcome,
            } => {
                ensure!(
                    (1..=MAX_ROOTS).contains(&roots.len()),
                    "a Welcome with {} candidate roots",
                    roots.len()
                );
                validate_wire_mailboxes(mailboxes)?;
                ensure!(!welcome.is_empty(), "empty Welcome body");
                v.extend_from_slice(&self.tag.0);
                put_ids(&mut v, roots)?;
                put_ids(&mut v, mailboxes)?;
                v.extend_from_slice(&subscribe.encode());
                v.extend_from_slice(&publish.encode());
                v.extend_from_slice(welcome);
            }
            Body::WelcomeOob {
                roots,
                mailboxes,
                subscribe,
                publish,
                tree_hash,
                chunk_count,
                tree_cipher_len,
                welcome,
            } => {
                ensure!(
                    (1..=MAX_ROOTS).contains(&roots.len()),
                    "a WelcomeOob with {} candidate roots",
                    roots.len()
                );
                validate_wire_mailboxes(mailboxes)?;
                validate_oob_meta(*chunk_count, *tree_cipher_len)?;
                ensure!(!welcome.is_empty(), "empty WelcomeOob body");
                v.extend_from_slice(&self.tag.0);
                put_ids(&mut v, roots)?;
                put_ids(&mut v, mailboxes)?;
                v.extend_from_slice(&subscribe.encode());
                v.extend_from_slice(&publish.encode());
                v.extend_from_slice(tree_hash);
                v.extend_from_slice(&chunk_count.to_be_bytes());
                v.extend_from_slice(&tree_cipher_len.to_be_bytes());
                v.extend_from_slice(welcome);
            }
            Body::TreeChunk {
                tree_hash,
                chunk_idx,
                chunk_count,
                data,
            } => {
                ensure!(
                    (1..=MAX_TREE_CHUNKS).contains(chunk_count),
                    "TreeChunk count {chunk_count} out of range 1..={MAX_TREE_CHUNKS}"
                );
                ensure!(
                    chunk_idx < chunk_count,
                    "TreeChunk index {chunk_idx} >= count {chunk_count}"
                );
                ensure!(
                    (1..=MAX_TREE_CHUNK).contains(&data.len()),
                    "TreeChunk payload length {} out of range 1..={MAX_TREE_CHUNK}",
                    data.len()
                );
                v.extend_from_slice(&self.tag.0);
                v.extend_from_slice(tree_hash);
                v.extend_from_slice(&chunk_idx.to_be_bytes());
                v.extend_from_slice(&chunk_count.to_be_bytes());
                v.extend_from_slice(data);
            }
            Body::Commit { msg } | Body::App { msg } | Body::Proposal { msg } => {
                ensure!(!msg.is_empty(), "empty group envelope body");
                compress_mls(msg, self.tag, &mut v);
            }
            Body::MigrateOffer {
                new_tag,
                secret,
                reason,
                group_type,
            } => {
                ensure!(*new_tag != self.tag, "migrate offer targets the same group");
                ensure!(*secret != [0; 16], "migrate offer has an empty secret");
                ensure!(
                    matches!(
                        *reason,
                        MIGRATE_REASON_ADMIN_HANDOFF
                            | MIGRATE_REASON_ADMIN_LOST
                            | MIGRATE_REASON_BACKUP_RESTORE
                    ),
                    "invalid migrate offer reason {reason}"
                );
                v.extend_from_slice(&self.tag.0);
                v.push(MIGRATE_FORMAT);
                v.extend_from_slice(&new_tag.0);
                v.extend_from_slice(secret);
                v.push(*reason);
                v.push(*group_type as u8);
            }
            Body::UpdateProposal { msg } => {
                ensure!(!msg.is_empty(), "empty update proposal");
                ensure!(
                    msg.len() <= MAX_UPDATE_PROPOSAL_BYTES,
                    "update proposal ({} B) exceeds {MAX_UPDATE_PROPOSAL_BYTES} bytes",
                    msg.len()
                );
                v.extend_from_slice(&self.tag.0);
                compress_mls(msg, self.tag, &mut v);
            }
            Body::CommitBundle { proposals, commit } => {
                ensure!(
                    (1..=MAX_BUNDLED_PROPOSALS).contains(&proposals.len()),
                    "commit bundle proposal count {} out of range 1..={MAX_BUNDLED_PROPOSALS}",
                    proposals.len()
                );
                ensure!(!commit.is_empty(), "empty commit bundle commit");
                v.push(proposals.len() as u8);
                let mut comp = Vec::new();
                for p in proposals {
                    ensure!(!p.is_empty(), "empty bundled update proposal");
                    ensure!(
                        p.len() <= MAX_UPDATE_PROPOSAL_BYTES,
                        "bundled update proposal ({} B) exceeds {MAX_UPDATE_PROPOSAL_BYTES} bytes",
                        p.len()
                    );
                    comp.clear();
                    compress_mls(p, self.tag, &mut comp);
                    let len = u16::try_from(comp.len())
                        .map_err(|_| anyhow::anyhow!("bundled proposal length overflow"))?;
                    v.extend_from_slice(&len.to_be_bytes());
                    v.extend_from_slice(&comp);
                }
                compress_mls(commit, self.tag, &mut v);
            }
            Body::KnockRefused { reason } => {
                v.extend_from_slice(&self.tag.0);
                v.push(*reason);
            }
        }
        Ok(v)
    }

    /// Decode an envelope delivered over `group` (`None` for unicast,
    /// `Some(tag)` for group delivery). Returns `Ok(None)` for a type the MLS
    /// layer doesn't define: it is ignored (spec/mls.md §3). Refuses any
    /// envelope delivered over the wrong path (bootstrap on group, or
    /// conversation traffic by unicast).
    pub fn decode_for(b: &[u8], group: Option<GroupTag>) -> Result<Option<Self>> {
        let Some(&kind) = b.first() else {
            bail!("empty envelope");
        };
        if !(KNOCK..=KNOCK_REFUSED).contains(&kind) {
            return Ok(None);
        }
        let mut r = Reader(&b[1..]);
        match kind {
            KNOCK | WELCOME | WELCOME_OOB | TREE_CHUNK => {
                ensure!(group.is_none(), "bootstrap envelope published to a group");
                let tag = GroupTag(r.take(16)?.try_into()?);
                let body = match kind {
                    KNOCK => Body::Knock {
                        proof: r.take(32)?.try_into()?,
                        key_package: r.rest()?,
                    },
                    WELCOME => Body::Welcome {
                        roots: {
                            let roots = r.ids()?;
                            ensure!(
                                (1..=MAX_ROOTS).contains(&roots.len()),
                                "a Welcome with {} candidate roots",
                                roots.len()
                            );
                            roots
                        },
                        mailboxes: {
                            let mailboxes = r.ids()?;
                            validate_wire_mailboxes(&mailboxes)?;
                            mailboxes
                        },
                        subscribe: Box::new(Capability::decode(r.take(CAP_LEN)?)?),
                        publish: Box::new(Capability::decode(r.take(CAP_LEN)?)?),
                        welcome: r.rest()?,
                    },
                    WELCOME_OOB => {
                        let roots = r.ids()?;
                        ensure!(
                            (1..=MAX_ROOTS).contains(&roots.len()),
                            "a WelcomeOob with {} candidate roots",
                            roots.len()
                        );
                        let mailboxes = r.ids()?;
                        validate_wire_mailboxes(&mailboxes)?;
                        let subscribe = Box::new(Capability::decode(r.take(CAP_LEN)?)?);
                        let publish = Box::new(Capability::decode(r.take(CAP_LEN)?)?);
                        let tree_hash: [u8; 32] = r.take(32)?.try_into()?;
                        let chunk_count = u16::from_be_bytes(r.take(2)?.try_into()?);
                        let tree_cipher_len = u32::from_be_bytes(r.take(4)?.try_into()?);
                        validate_oob_meta(chunk_count, tree_cipher_len)?;
                        let welcome = r.rest()?;
                        Body::WelcomeOob {
                            roots,
                            mailboxes,
                            subscribe,
                            publish,
                            tree_hash,
                            chunk_count,
                            tree_cipher_len,
                            welcome,
                        }
                    }
                    TREE_CHUNK => {
                        let tree_hash: [u8; 32] = r.take(32)?.try_into()?;
                        let chunk_idx = u16::from_be_bytes(r.take(2)?.try_into()?);
                        let chunk_count = u16::from_be_bytes(r.take(2)?.try_into()?);
                        ensure!(
                            (1..=MAX_TREE_CHUNKS).contains(&chunk_count),
                            "TreeChunk count {chunk_count} out of range 1..={MAX_TREE_CHUNKS}"
                        );
                        ensure!(
                            chunk_idx < chunk_count,
                            "TreeChunk index {chunk_idx} >= count {chunk_count}"
                        );
                        let data = r.rest()?;
                        ensure!(
                            data.len() <= MAX_TREE_CHUNK,
                            "TreeChunk payload length {} exceeds {MAX_TREE_CHUNK}",
                            data.len()
                        );
                        Body::TreeChunk {
                            tree_hash,
                            chunk_idx,
                            chunk_count,
                            data,
                        }
                    }
                    _ => unreachable!(),
                };
                Ok(Some(Self { tag, body }))
            }
            MIGRATE_OFFER => {
                ensure!(group.is_none(), "bootstrap envelope published to a group");
                let tag = GroupTag(r.take(16)?.try_into()?);
                let format = r.take(1)?[0];
                if format != MIGRATE_FORMAT {
                    return Ok(None);
                }
                let new_tag = GroupTag(r.take(16)?.try_into()?);
                let secret: [u8; 16] = r.take(16)?.try_into()?;
                let reason = r.take(1)?[0];
                let group_type = GroupType::from_byte(r.take(1)?[0])?;
                ensure!(r.0.is_empty(), "trailing bytes in migrate offer");
                ensure!(new_tag != tag, "migrate offer targets the same group");
                ensure!(secret != [0; 16], "migrate offer has an empty secret");
                ensure!(
                    matches!(
                        reason,
                        MIGRATE_REASON_ADMIN_HANDOFF
                            | MIGRATE_REASON_ADMIN_LOST
                            | MIGRATE_REASON_BACKUP_RESTORE
                    ),
                    "invalid migrate offer reason {reason}"
                );
                Ok(Some(Self {
                    tag,
                    body: Body::MigrateOffer {
                        new_tag,
                        secret,
                        reason,
                        group_type,
                    },
                }))
            }
            UPDATE_PROPOSAL => {
                ensure!(group.is_none(), "bootstrap envelope published to a group");
                let tag = GroupTag(r.take(16)?.try_into()?);
                let raw = r.rest()?;
                ensure!(
                    raw.len() <= MAX_UPDATE_PROPOSAL_BYTES + 1,
                    "update proposal ({} B compressed) exceeds cap",
                    raw.len()
                );
                let msg = decompress_mls(&raw, tag)?;
                ensure!(
                    msg.len() <= MAX_UPDATE_PROPOSAL_BYTES,
                    "update proposal ({} B) exceeds {MAX_UPDATE_PROPOSAL_BYTES} bytes",
                    msg.len()
                );
                Ok(Some(Self {
                    tag,
                    body: Body::UpdateProposal { msg },
                }))
            }
            COMMIT | APP | PROPOSAL => {
                let Some(tag) = group else {
                    bail!("conversation traffic sent by unicast");
                };
                let raw = r.rest()?;
                let msg = decompress_mls(&raw, tag)?;
                let body = match kind {
                    COMMIT => Body::Commit { msg },
                    APP => Body::App { msg },
                    _ => Body::Proposal { msg },
                };
                Ok(Some(Self { tag, body }))
            }
            COMMIT_BUNDLE => {
                let Some(tag) = group else {
                    bail!("conversation traffic sent by unicast");
                };
                let count = r.take(1)?[0] as usize;
                ensure!(
                    (1..=MAX_BUNDLED_PROPOSALS).contains(&count),
                    "commit bundle proposal count {count} out of range 1..={MAX_BUNDLED_PROPOSALS}"
                );
                let mut proposals = Vec::with_capacity(count);
                for _ in 0..count {
                    let comp_len = u16::from_be_bytes(r.take(2)?.try_into()?) as usize;
                    ensure!(
                        (1..=MAX_UPDATE_PROPOSAL_BYTES + 1).contains(&comp_len),
                        "bundled update proposal length {comp_len} out of range"
                    );
                    let comp = r.take(comp_len)?;
                    let msg = decompress_mls(comp, tag)?;
                    ensure!(
                        msg.len() <= MAX_UPDATE_PROPOSAL_BYTES,
                        "bundled update proposal ({} B) exceeds {MAX_UPDATE_PROPOSAL_BYTES} bytes",
                        msg.len()
                    );
                    proposals.push(msg);
                }
                let raw_commit = r.rest()?;
                let commit = decompress_mls(&raw_commit, tag)?;
                Ok(Some(Self {
                    tag,
                    body: Body::CommitBundle { proposals, commit },
                }))
            }
            KNOCK_REFUSED => {
                ensure!(group.is_none(), "bootstrap envelope published to a group");
                let tag = GroupTag(r.take(16)?.try_into()?);
                let reason = r.take(1)?[0];
                ensure!(r.0.is_empty(), "trailing bytes in a refused knock");
                Ok(Some(Self {
                    tag,
                    body: Body::KnockRefused { reason },
                }))
            }
            _ => unreachable!(),
        }
    }

    /// Decode a unicast bootstrap envelope (`Knock`, `Welcome`, `WelcomeOob`,
    /// `TreeChunk`, `MigrateOffer`, `UpdateProposal`, or `KnockRefused`).
    pub fn decode(b: &[u8]) -> Result<Option<Self>> {
        Self::decode_for(b, None)
    }

    /// Whether this envelope travels by unicast (conversation bootstrap or
    /// member-to-admin proposal) rather than on its conversation's group.
    pub fn by_unicast(&self) -> bool {
        matches!(
            self.body,
            Body::Knock { .. }
                | Body::Welcome { .. }
                | Body::WelcomeOob { .. }
                | Body::TreeChunk { .. }
                | Body::MigrateOffer { .. }
                | Body::UpdateProposal { .. }
                | Body::KnockRefused { .. }
        )
    }

    /// Refuse an envelope that arrived another way than its type travels;
    /// `group` is the group it was published to (`None`: unicast).
    pub fn check_path(&self, group: Option<GroupTag>) -> Result<()> {
        match (self.by_unicast(), group) {
            (true, None) => Ok(()),
            (false, Some(g)) if g == self.tag => Ok(()),
            (true, Some(_)) => bail!("bootstrap envelope published to a group"),
            (false, None) => bail!("conversation traffic sent by unicast"),
            (false, Some(_)) => bail!("envelope published to another conversation's group"),
        }
    }
}

pub const TEXT: u8 = 1;
pub const ACK: u8 = 2;
pub const NAME: u8 = 3;
pub const ATTACHMENT: u8 = 4;
pub const GROUP_META: u8 = 5;
pub const MIGRATED: u8 = 6;
pub const GROUP_MAILBOXES: u8 = 7;
pub const REACTION: u8 = 8;
/// Maximum UTF-8 byte length of a device display name (spec/mls.md §4).
pub const MAX_NAME_BYTES: usize = 32;
/// `Plain::GroupMeta` format version 1 (spec/mls.md §4).
pub const GROUP_META_FORMAT_V1: u8 = 0x01;
/// `Plain::GroupMailboxes` format version 1 (spec/mls.md §4).
pub const GROUP_MAILBOXES_FORMAT_V1: u8 = 0x01;
/// `Plain::Reaction` format version 1 (spec/mls.md §4).
pub const REACTION_FORMAT_V1: u8 = 0x01;
/// Maximum UTF-8 byte length of a shared group name (spec/mls.md §4).
pub const MAX_GROUP_NAME_BYTES: usize = 64;
/// Maximum UTF-8 byte length of an emoji group avatar (spec/mls.md §4).
pub const MAX_AVATAR_EMOJI_BYTES: usize = 32;
/// Maximum UTF-8 byte length of a reaction emoji (spec/mls.md §4).
pub const MAX_REACTION_EMOJI_BYTES: usize = 32;
const AVATAR_NONE: u8 = 0;
const AVATAR_EMOJI: u8 = 1;
const AVATAR_ICON: u8 = 2;
/// `Plain::Attachment` descriptor format version 1: legacy unpadded blobs (spec/media.md §3).
pub const ATTACHMENT_FORMAT_V1: u8 = 0x01;
/// `Plain::Attachment` descriptor format version 2: bucket-padded blobs (spec/media.md §3).
pub const ATTACHMENT_FORMAT_V2: u8 = 0x02;
/// Maximum ASCII byte length of a MIME type in `AttachmentDescriptor`.
pub const MAX_MIME_LEN: usize = 64;
/// Maximum byte length of an inline preview (ThumbHash or waveform peaks).
pub const MAX_PREVIEW_LEN: usize = 64;
/// Maximum UTF-8 byte length of an attachment caption.
pub const MAX_CAPTION_LEN: usize = 4_000;
const BLOB_CHUNK_PLAIN_LEN: u64 = 65_536;
const BLOB_TAG_LEN: u64 = 16;
const MIN_BLOB_CIPHER_LEN: u32 = 17;
const MAX_BLOB_CIPHER_LEN: u32 = 33_554_432;
const BLOB_MIN_PADDED_PLAIN_LEN: u32 = 16_384;
const BLOB_MAX_PLAIN_LEN: u32 = 33_546_240;

const fn blob_padded_plaintext_size(plaintext_size: u32) -> Option<u32> {
    if plaintext_size == 0 || plaintext_size > BLOB_MAX_PLAIN_LEN {
        return None;
    }
    if plaintext_size <= BLOB_MIN_PADDED_PLAIN_LEN {
        return Some(BLOB_MIN_PADDED_PLAIN_LEN);
    }
    let bucket = plaintext_size.next_power_of_two();
    if bucket > BLOB_MAX_PLAIN_LEN {
        Some(BLOB_MAX_PLAIN_LEN)
    } else {
        Some(bucket)
    }
}

/// Media category in `Plain::Attachment` (spec/media.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MediaKind {
    Photo = 1,
    Audio = 2,
    Video = 3,
}

impl MediaKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Photo),
            2 => Ok(Self::Audio),
            3 => Ok(Self::Video),
            other => bail!("unknown attachment media_kind {other}"),
        }
    }
}

/// Attachment descriptor carried in `Plain::Attachment` (spec/media.md §3).
/// Supports format `0x01` (legacy unpadded) and format `0x02` (bucket-padded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentDescriptor {
    pub format: u8,
    pub media_kind: MediaKind,
    pub mime: String,
    pub blob_id: [u8; 32],
    pub key: [u8; 32],
    pub plaintext_size: u32,
    pub ciphertext_size: u32,
    pub width: u16,
    pub height: u16,
    pub duration_ms: u32,
    pub preview: Vec<u8>,
    pub caption: String,
}

impl AttachmentDescriptor {
    /// Validate all field constraints and the §2 chunked-AEAD length invariant
    /// (spec/media.md §2, §3).
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.format, ATTACHMENT_FORMAT_V1 | ATTACHMENT_FORMAT_V2),
            "unsupported attachment format 0x{:02x}",
            self.format
        );
        ensure!(
            (1..=MAX_MIME_LEN).contains(&self.mime.len()),
            "attachment mime length must be 1..={MAX_MIME_LEN}"
        );
        ensure!(
            self.mime
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase()),
            "attachment mime must be lowercase printable ASCII without whitespace"
        );
        ensure!(
            self.plaintext_size > 0,
            "attachment plaintext_size must be > 0"
        );
        ensure!(
            (MIN_BLOB_CIPHER_LEN..=MAX_BLOB_CIPHER_LEN).contains(&self.ciphertext_size),
            "attachment ciphertext_size {} outside {MIN_BLOB_CIPHER_LEN}..={MAX_BLOB_CIPHER_LEN}",
            self.ciphertext_size
        );
        let stream_plain = match self.format {
            ATTACHMENT_FORMAT_V1 => u64::from(self.plaintext_size),
            ATTACHMENT_FORMAT_V2 => {
                let padded = blob_padded_plaintext_size(self.plaintext_size).ok_or_else(|| {
                    anyhow::anyhow!(
                        "attachment plaintext_size {} exceeds maximum padded size",
                        self.plaintext_size
                    )
                })?;
                u64::from(padded)
            }
            _ => unreachable!("checked above"),
        };
        let chunks = stream_plain.div_ceil(BLOB_CHUNK_PLAIN_LEN);
        let expected_cipher = stream_plain + BLOB_TAG_LEN * chunks;
        ensure!(
            u64::from(self.ciphertext_size) == expected_cipher,
            "attachment ciphertext_size {} does not match expected {} for format 0x{:02x} plaintext_size {}",
            self.ciphertext_size,
            expected_cipher,
            self.format,
            self.plaintext_size
        );
        ensure!(
            self.preview.len() <= MAX_PREVIEW_LEN,
            "attachment preview length {} exceeds {MAX_PREVIEW_LEN}",
            self.preview.len()
        );
        ensure!(
            self.caption.len() <= MAX_CAPTION_LEN,
            "attachment caption length {} exceeds {MAX_CAPTION_LEN}",
            self.caption.len()
        );
        Ok(())
    }

    /// Encode this descriptor using its format byte (`0x01` or `0x02`; spec/media.md §3).
    /// Callers should call [`Self::validate`] first.
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + 1
                + 1
                + self.mime.len()
                + 32
                + 32
                + 4
                + 4
                + 2
                + 2
                + 4
                + 1
                + self.preview.len()
                + 2
                + self.caption.len(),
        );
        out.push(self.format);
        out.push(self.media_kind as u8);
        out.push(self.mime.len() as u8);
        out.extend_from_slice(self.mime.as_bytes());
        out.extend_from_slice(&self.blob_id);
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.plaintext_size.to_be_bytes());
        out.extend_from_slice(&self.ciphertext_size.to_be_bytes());
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.duration_ms.to_be_bytes());
        out.push(self.preview.len() as u8);
        out.extend_from_slice(&self.preview);
        out.extend_from_slice(&(self.caption.len() as u16).to_be_bytes());
        out.extend_from_slice(self.caption.as_bytes());
        out
    }

    /// Decode a `Plain::Attachment` body. Returns `Ok(None)` for an unknown
    /// format byte (forward compatibility, spec/media.md §3), and `Err` for
    /// empty or malformed format-`0x01` / format-`0x02` bodies.
    pub fn decode_body(body: &[u8]) -> Result<Option<Self>> {
        let Some(&format) = body.first() else {
            bail!("empty attachment body");
        };
        if !matches!(format, ATTACHMENT_FORMAT_V1 | ATTACHMENT_FORMAT_V2) {
            return Ok(None);
        }
        let mut r = Reader(&body[1..]);
        let media_kind = MediaKind::from_u8(r.take(1)?[0])?;
        let mime_len = r.take(1)?[0] as usize;
        let mime = String::from_utf8(r.take(mime_len)?.to_vec())?;
        let blob_id: [u8; 32] = r.take(32)?.try_into()?;
        let key: [u8; 32] = r.take(32)?.try_into()?;
        let plaintext_size = u32::from_be_bytes(r.take(4)?.try_into()?);
        let ciphertext_size = u32::from_be_bytes(r.take(4)?.try_into()?);
        let width = u16::from_be_bytes(r.take(2)?.try_into()?);
        let height = u16::from_be_bytes(r.take(2)?.try_into()?);
        let duration_ms = u32::from_be_bytes(r.take(4)?.try_into()?);
        let preview_len = r.take(1)?[0] as usize;
        let preview = r.take(preview_len)?.to_vec();
        let caption_len = u16::from_be_bytes(r.take(2)?.try_into()?) as usize;
        let caption = String::from_utf8(r.take(caption_len)?.to_vec())?;
        ensure!(r.0.is_empty(), "trailing bytes in attachment descriptor");
        let desc = Self {
            format,
            media_kind,
            mime,
            blob_id,
            key,
            plaintext_size,
            ciphertext_size,
            width,
            height,
            duration_ms,
            preview,
            caption,
        };
        desc.validate()?;
        Ok(Some(desc))
    }
}

/// Validate a device display name on the wire or from the user: 1 to 32 bytes
/// of UTF-8, not whitespace-only, and with no control characters.
pub fn validate_name(name: &str) -> Result<()> {
    ensure!(!name.trim().is_empty(), "device name must not be empty");
    ensure!(
        name.len() <= MAX_NAME_BYTES,
        "device name must be at most {MAX_NAME_BYTES} bytes"
    );
    ensure!(
        !name.chars().any(char::is_control),
        "device name must not contain control characters"
    );
    Ok(())
}

/// Validate a shared group name on the wire or after trimming: 0 to 64 bytes
/// of UTF-8, trimmed, with no control characters. An empty name clears the
/// shared name so applications title the conversation from its members
/// (spec/mls.md §4).
pub fn validate_group_name(name: &str) -> Result<()> {
    ensure!(
        name.len() <= MAX_GROUP_NAME_BYTES,
        "group name must be at most {MAX_GROUP_NAME_BYTES} bytes"
    );
    ensure!(
        !name.chars().any(char::is_control),
        "group name must not contain control characters"
    );
    ensure!(
        name == name.trim(),
        "group name must not have leading or trailing whitespace"
    );
    Ok(())
}

/// Shared group avatar carried in `Plain::GroupMeta` (spec/mls.md §4).
///
/// Unrecognized `color` or `icon` ids decode cleanly so newer palettes or icon
/// sets degrade gracefully to defaults on older builds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GroupAvatar {
    #[default]
    None,
    Emoji {
        color: u8,
        emoji: String,
    },
    Icon {
        color: u8,
        icon: u8,
    },
}

impl GroupAvatar {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Emoji { emoji, .. } => {
                ensure!(
                    (1..=MAX_AVATAR_EMOJI_BYTES).contains(&emoji.len()),
                    "avatar emoji must be 1..={MAX_AVATAR_EMOJI_BYTES} bytes"
                );
                ensure!(
                    !emoji.chars().any(|c| c.is_control() || c.is_whitespace()),
                    "avatar emoji must not contain control or whitespace characters"
                );
                Ok(())
            }
            Self::Icon { color, icon } => {
                ensure!(
                    *color != 0 || *icon != 0,
                    "icon avatar must specify a color or icon"
                );
                Ok(())
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::None => out.push(AVATAR_NONE),
            Self::Emoji { color, emoji } => {
                out.push(AVATAR_EMOJI);
                out.push(*color);
                out.push(emoji.len() as u8);
                out.extend_from_slice(emoji.as_bytes());
            }
            Self::Icon { color, icon } => {
                out.push(AVATAR_ICON);
                out.push(*color);
                out.push(*icon);
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let avatar = Self::decode_from(&mut r)?;
        ensure!(r.0.is_empty(), "trailing bytes in group avatar");
        Ok(avatar)
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self> {
        let kind = r.take(1)?[0];
        let avatar = match kind {
            AVATAR_NONE => Self::None,
            AVATAR_EMOJI => {
                let color = r.take(1)?[0];
                let len = r.take(1)?[0] as usize;
                let emoji = String::from_utf8(r.take(len)?.to_vec())?;
                Self::Emoji { color, emoji }
            }
            AVATAR_ICON => {
                let color = r.take(1)?[0];
                let icon = r.take(1)?[0];
                Self::Icon { color, icon }
            }
            other => bail!("unknown group avatar kind {other}"),
        };
        avatar.validate()?;
        Ok(avatar)
    }
}

/// Format-`0x01` shared group metadata carried in `Plain::GroupMeta`
/// (spec/mls.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMeta {
    pub version: u32,
    pub name: String,
    pub avatar: GroupAvatar,
}

impl GroupMeta {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version >= 1, "group metadata version must be >= 1");
        validate_group_name(&self.name)?;
        self.avatar.validate()?;
        Ok(())
    }

    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + 1 + self.name.len() + 4);
        out.push(GROUP_META_FORMAT_V1);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.name.len() as u8);
        out.extend_from_slice(self.name.as_bytes());
        self.avatar.encode_into(&mut out);
        out
    }

    /// Decode a `Plain::GroupMeta` body. Returns `Ok(None)` for an unknown
    /// format byte (forward compatibility, spec/mls.md §4), and `Err` for
    /// empty or malformed format-`0x01` bodies.
    pub fn decode_body(body: &[u8]) -> Result<Option<Self>> {
        let Some(&format) = body.first() else {
            bail!("empty group metadata body");
        };
        if format != GROUP_META_FORMAT_V1 {
            return Ok(None);
        }
        let mut r = Reader(&body[1..]);
        let version = u32::from_be_bytes(r.take(4)?.try_into()?);
        let name_len = r.take(1)?[0] as usize;
        let name = String::from_utf8(r.take(name_len)?.to_vec())?;
        let avatar = GroupAvatar::decode_from(&mut r)?;
        ensure!(r.0.is_empty(), "trailing bytes in group metadata");
        let meta = Self {
            version,
            name,
            avatar,
        };
        meta.validate()?;
        Ok(Some(meta))
    }
}

/// Format-`0x01` group mailbox list carried in `Plain::GroupMailboxes`
/// (spec/mls.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMailboxes {
    pub version: u32,
    pub mailboxes: Vec<NodeId>,
}

impl GroupMailboxes {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version >= 1, "group mailboxes version must be >= 1");
        validate_wire_mailboxes(&self.mailboxes)?;
        Ok(())
    }

    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + 1 + 16 * self.mailboxes.len());
        out.push(GROUP_MAILBOXES_FORMAT_V1);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.mailboxes.len() as u8);
        for mb in &self.mailboxes {
            out.extend_from_slice(&mb.0);
        }
        out
    }

    /// Decode a `Plain::GroupMailboxes` body. Returns `Ok(None)` for an unknown
    /// format byte (forward compatibility, spec/mls.md §4), and `Err` for
    /// empty or malformed format-`0x01` bodies.
    pub fn decode_body(body: &[u8]) -> Result<Option<Self>> {
        let Some(&format) = body.first() else {
            bail!("empty group mailboxes body");
        };
        if format != GROUP_MAILBOXES_FORMAT_V1 {
            return Ok(None);
        }
        let mut r = Reader(&body[1..]);
        let version = u32::from_be_bytes(r.take(4)?.try_into()?);
        let mailboxes = r.ids()?;
        ensure!(r.0.is_empty(), "trailing bytes in group mailboxes");
        let gm = Self { version, mailboxes };
        gm.validate()?;
        Ok(Some(gm))
    }
}

/// Validate a reaction emoji string (empty removes the reaction; non-empty must
/// be `1..=MAX_REACTION_EMOJI_BYTES` UTF-8 bytes without control or whitespace
/// characters, spec/mls.md §4).
pub fn validate_reaction_emoji(emoji: &str) -> Result<()> {
    if emoji.is_empty() {
        return Ok(());
    }
    ensure!(
        emoji.len() <= MAX_REACTION_EMOJI_BYTES,
        "reaction emoji must be at most {MAX_REACTION_EMOJI_BYTES} bytes"
    );
    ensure!(
        !emoji.chars().any(|c| c.is_control() || c.is_whitespace()),
        "reaction emoji must not contain control or whitespace characters"
    );
    Ok(())
}

/// Format-`0x01` emoji reaction payload carried in `Plain::Reaction`
/// (spec/mls.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReactionPayload {
    pub target_src: NodeId,
    pub target_msg_id: [u8; 8],
    pub version: u32,
    /// Empty string removes the sender's reaction on `(target_src, target_msg_id)`.
    pub emoji: String,
}

impl ReactionPayload {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version >= 1, "reaction version must be >= 1");
        validate_reaction_emoji(&self.emoji)?;
        Ok(())
    }

    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 16 + 8 + 4 + 1 + self.emoji.len());
        out.push(REACTION_FORMAT_V1);
        out.extend_from_slice(&self.target_src.0);
        out.extend_from_slice(&self.target_msg_id);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.emoji.len() as u8);
        out.extend_from_slice(self.emoji.as_bytes());
        out
    }

    /// Decode a `Plain::Reaction` body. Returns `Ok(None)` for an unknown
    /// format byte (forward compatibility, spec/mls.md §4), and `Err` for
    /// empty or malformed format-`0x01` bodies.
    pub fn decode_body(body: &[u8]) -> Result<Option<Self>> {
        let Some(&format) = body.first() else {
            bail!("empty reaction body");
        };
        if format != REACTION_FORMAT_V1 {
            return Ok(None);
        }
        let mut r = Reader(&body[1..]);
        let target_src = NodeId(r.take(16)?.try_into()?);
        let target_msg_id: [u8; 8] = r.take(8)?.try_into()?;
        let version = u32::from_be_bytes(r.take(4)?.try_into()?);
        let emoji_len = r.take(1)?[0] as usize;
        let emoji = String::from_utf8(r.take(emoji_len)?.to_vec())?;
        ensure!(r.0.is_empty(), "trailing bytes in reaction");
        let payload = Self {
            target_src,
            target_msg_id,
            version,
            emoji,
        };
        payload.validate()?;
        Ok(Some(payload))
    }
}

/// The plaintext of an `App` message (spec/mls.md §4, spec/media.md §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plain {
    Text {
        id: [u8; 8],
        text: String,
    },
    Ack {
        id: [u8; 8],
    },
    Name {
        id: [u8; 8],
        version: u32,
        name: String,
    },
    Attachment {
        id: [u8; 8],
        attachment: Box<AttachmentDescriptor>,
    },
    GroupMeta {
        id: [u8; 8],
        meta: Box<GroupMeta>,
    },
    Migrated {
        id: [u8; 8],
        new_tag: GroupTag,
        new_admin: NodeId,
        secret: [u8; 16],
        reason: u8,
        /// The new group's type.
        group_type: GroupType,
    },
    GroupMailboxes {
        id: [u8; 8],
        mailboxes: Box<GroupMailboxes>,
    },
    Reaction {
        id: [u8; 8],
        reaction: Box<ReactionPayload>,
    },
}

impl Plain {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Plain::Text { id, text } => [&[TEXT][..], id, text.as_bytes()].concat(),
            Plain::Ack { id } => [&[ACK][..], id].concat(),
            Plain::Name { id, version, name } => {
                [&[NAME][..], id, &version.to_be_bytes(), name.as_bytes()].concat()
            }
            Plain::Attachment { id, attachment } => {
                [&[ATTACHMENT][..], id, &attachment.encode_body()].concat()
            }
            Plain::GroupMeta { id, meta } => [&[GROUP_META][..], id, &meta.encode_body()].concat(),
            Plain::Migrated {
                id,
                new_tag,
                new_admin,
                secret,
                reason,
                group_type,
            } => [
                &[MIGRATED][..],
                id,
                &[MIGRATE_FORMAT],
                &new_tag.0,
                &new_admin.0,
                secret,
                &[*reason, *group_type as u8],
            ]
            .concat(),
            Plain::GroupMailboxes { id, mailboxes } => {
                [&[GROUP_MAILBOXES][..], id, &mailboxes.encode_body()].concat()
            }
            Plain::Reaction { id, reaction } => {
                [&[REACTION][..], id, &reaction.encode_body()].concat()
            }
        }
    }

    /// `None` for a type spec/mls.md §4 doesn't define (or an `Attachment`,
    /// `GroupMeta`, `Migrated`, `GroupMailboxes`, or `Reaction` with an
    /// unknown format byte): it is ignored.
    pub fn decode(b: &[u8]) -> Result<Option<Self>> {
        let Some(&kind) = b.first() else {
            bail!("empty plaintext");
        };
        if !(TEXT..=REACTION).contains(&kind) {
            return Ok(None);
        }
        ensure!(b.len() >= 9, "short plaintext");
        let id: [u8; 8] = b[1..9].try_into()?;
        let body = &b[9..];
        Ok(Some(match kind {
            TEXT => Plain::Text {
                id,
                text: String::from_utf8(body.to_vec())?,
            },
            ACK => {
                ensure!(body.is_empty(), "an ack with a body");
                Plain::Ack { id }
            }
            NAME => {
                ensure!(body.len() >= 4, "short name message");
                let version = u32::from_be_bytes(body[..4].try_into()?);
                let name = String::from_utf8(body[4..].to_vec())?;
                validate_name(&name)?;
                Plain::Name { id, version, name }
            }
            ATTACHMENT => match AttachmentDescriptor::decode_body(body)? {
                Some(attachment) => Plain::Attachment {
                    id,
                    attachment: Box::new(attachment),
                },
                None => return Ok(None),
            },
            GROUP_META => match GroupMeta::decode_body(body)? {
                Some(meta) => Plain::GroupMeta {
                    id,
                    meta: Box::new(meta),
                },
                None => return Ok(None),
            },
            MIGRATED => {
                let Some(&format) = body.first() else {
                    bail!("short migrated message");
                };
                if format != MIGRATE_FORMAT {
                    return Ok(None);
                }
                ensure!(body.len() == 51, "invalid migrated message length");
                let new_tag = GroupTag(body[1..17].try_into()?);
                let new_admin = NodeId(body[17..33].try_into()?);
                let secret: [u8; 16] = body[33..49].try_into()?;
                let reason = body[49];
                let group_type = GroupType::from_byte(body[50])?;
                ensure!(secret != [0; 16], "migrated message has an empty secret");
                ensure!(
                    matches!(
                        reason,
                        MIGRATE_REASON_ADMIN_HANDOFF | MIGRATE_REASON_ADMIN_LOST
                    ),
                    "invalid migrated message reason {reason}"
                );
                Plain::Migrated {
                    id,
                    new_tag,
                    new_admin,
                    secret,
                    reason,
                    group_type,
                }
            }
            GROUP_MAILBOXES => match GroupMailboxes::decode_body(body)? {
                Some(mailboxes) => Plain::GroupMailboxes {
                    id,
                    mailboxes: Box::new(mailboxes),
                },
                None => return Ok(None),
            },
            REACTION => match ReactionPayload::decode_body(body)? {
                Some(reaction) => Plain::Reaction {
                    id,
                    reaction: Box::new(reaction),
                },
                None => return Ok(None),
            },
            _ => unreachable!(),
        }))
    }
}

/// A single-use invitation into a conversation, from its admin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub group_type: GroupType,
    pub admin: NodeId,
    pub tag: GroupTag,
    pub secret: [u8; 16],
    /// Seconds by the admin's own clock (only the admin reads it).
    pub expires: u32,
}

pub const OFFER_PREFIX: &str = "chat2:";
/// Offers before group types.
const OLD_OFFER_PREFIX: &str = "chat1:";
/// group type (1), admin (16), tag (16), secret (16), expires (4).
const OFFER_LEN: usize = 53;

impl Offer {
    pub fn encode(&self) -> String {
        let b = [
            &[self.group_type as u8][..],
            &self.admin.0,
            &self.tag.0,
            &self.secret,
            &self.expires.to_be_bytes(),
        ]
        .concat();
        format!("{OFFER_PREFIX}{}", data_encoding::BASE32_NOPAD.encode(&b))
    }

    pub fn decode(s: &str) -> Result<Self> {
        let s = s.trim();
        ensure!(
            !s.starts_with(OLD_OFFER_PREFIX),
            "this invitation is from an older version: ask for a new one"
        );
        let Some(t) = s.strip_prefix(OFFER_PREFIX) else {
            bail!("not a chat offer");
        };
        let b = data_encoding::BASE32_NOPAD.decode(t.as_bytes())?;
        ensure!(b.len() == OFFER_LEN, "an offer is {OFFER_LEN} bytes");
        Ok(Self {
            group_type: GroupType::from_byte(b[0])?,
            admin: NodeId(b[1..17].try_into()?),
            tag: GroupTag(b[17..33].try_into()?),
            secret: b[33..49].try_into()?,
            expires: u32::from_be_bytes(b[49..53].try_into()?),
        })
    }

    /// What a knocking node presents: it holds this offer, for itself.
    pub fn proof(&self, joiner: NodeId) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret).expect("any key length");
        mac.update(b"knock");
        mac.update(&joiner.0);
        mac.update(&self.tag.0);
        mac.finalize().into_bytes().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::msg::Right;

    fn cap(right: Right) -> Capability {
        Capability {
            node: NodeId([7; 16]),
            admin_pub: [8; 32],
            nonce: 0x0102_0304,
            right,
            version: 9,
            sig: [0xAB; 64],
        }
    }

    #[test]
    fn paths() {
        let e = Envelope {
            tag: GroupTag([3; 16]),
            body: Body::Commit { msg: vec![1, 2, 3] },
        };
        assert!(e.check_path(Some(e.tag)).is_ok());
        assert!(e.check_path(None).is_err(), "a commit by unicast");
        assert!(e.check_path(Some(GroupTag([4; 16]))).is_err());
        let k = Envelope {
            tag: e.tag,
            body: Body::Knock {
                proof: [0; 32],
                key_package: vec![1],
            },
        };
        assert!(k.check_path(None).is_ok());
        assert!(k.check_path(Some(k.tag)).is_err(), "a knock on the group");
    }

    /// Each body exactly as spec/mls.md §3 lays it out.
    #[test]
    fn byte_layouts() {
        let tag = GroupTag([3; 16]);
        let head = |t: u8| [&[t][..], &tag.0].concat();
        let knock = Envelope {
            tag,
            body: Body::Knock {
                proof: [5; 32],
                key_package: vec![0xAA, 0xBB],
            },
        };
        let want = [head(KNOCK), vec![5; 32], vec![0xAA, 0xBB]].concat();
        assert_eq!(knock.encode().unwrap(), want);
        assert_eq!(Envelope::decode(&want).unwrap(), Some(knock));

        let (sub, publ) = (cap(Right::Subscribe), cap(Right::Publish));
        let welcome = Envelope {
            tag,
            body: Body::Welcome {
                roots: vec![NodeId([1; 16]), NodeId([2; 16])],
                mailboxes: vec![NodeId([4; 16])],
                subscribe: Box::new(sub.clone()),
                publish: Box::new(publ.clone()),
                welcome: vec![0xCC],
            },
        };
        let want = [
            head(WELCOME),
            vec![2],
            vec![1; 16],
            vec![2; 16],
            vec![1],
            vec![4; 16],
            sub.encode(),
            publ.encode(),
            vec![0xCC],
        ]
        .concat();
        assert_eq!(want.len(), 17 + 1 + 32 + 1 + 16 + 244 + 1);
        assert_eq!(welcome.encode().unwrap(), want);
        assert_eq!(Envelope::decode(&want).unwrap(), Some(welcome));

        for (t, body) in [
            (COMMIT, Body::Commit { msg: vec![9, 9] }),
            (APP, Body::App { msg: vec![9, 9] }),
            (PROPOSAL, Body::Proposal { msg: vec![9, 9] }),
        ] {
            let e = Envelope { tag, body };
            let want = vec![t, WF_RAW, 9, 9];
            assert_eq!(e.encode().unwrap(), want);
            assert_eq!(Envelope::decode_for(&want, Some(tag)).unwrap(), Some(e));
            assert!(Envelope::decode_for(&want, None).is_err());
        }

        // Lossless MLS header compression saves 27 bytes for epochs < 128 and
        // roundtrips arbitrary epochs (including 1_000_000).
        for (wf, epoch) in [(WF_PUBLIC, 0u64), (WF_PRIVATE, 42), (WF_PRIVATE, 1_000_000)] {
            let mut mls = vec![0x00, 0x01, 0x00, wf, 16];
            mls.extend_from_slice(&tag.0);
            mls.extend_from_slice(&epoch.to_be_bytes());
            mls.extend_from_slice(b"ciphertext");
            let e = Envelope {
                tag,
                body: Body::App { msg: mls.clone() },
            };
            let enc = e.encode().unwrap();
            if epoch < 128 {
                // 1 B envelope kind + 1 B wf + 1 B epoch varint + body (vs 1 + 16 + 29 + body)
                assert_eq!(enc.len(), 3 + b"ciphertext".len());
            }
            assert_eq!(Envelope::decode_for(&enc, Some(tag)).unwrap(), Some(e));
        }

        // Other types are ignored, not refused.
        assert_eq!(Envelope::decode_for(&[0], None).unwrap(), None);
        assert_eq!(
            Envelope::decode_for(&[0x0c, 1, 2], Some(tag)).unwrap(),
            None
        );
        assert_eq!(Envelope::decode_for(&[0x10], None).unwrap(), None);

        // KnockRefused: 18 bytes, by unicast only.
        let refused = Envelope {
            tag,
            body: Body::KnockRefused {
                reason: KNOCK_REFUSED_FULL,
            },
        };
        let enc = refused.encode().unwrap();
        assert_eq!(enc, [&[11][..], &tag.0, &[1]].concat());
        assert_eq!(Envelope::decode(&enc).unwrap(), Some(refused));
        assert!(Envelope::decode_for(&enc, Some(tag)).is_err());
        assert!(Envelope::decode(&enc[..17]).is_err());
        assert!(Envelope::decode(&[&enc[..], &[0]].concat()).is_err());

        // WelcomeOob and TreeChunk round-trip and enforce path/size bounds.
        let oob = Envelope {
            tag,
            body: Body::WelcomeOob {
                roots: vec![NodeId([1; 16])],
                mailboxes: vec![NodeId([4; 16])],
                subscribe: Box::new(sub.clone()),
                publish: Box::new(publ.clone()),
                tree_hash: [0xAB; 32],
                chunk_count: 2,
                tree_cipher_len: 16_017,
                welcome: vec![0xCC, 0xDD],
            },
        };
        let oob_bytes = oob.encode().unwrap();
        assert_eq!(Envelope::decode(&oob_bytes).unwrap(), Some(oob.clone()));
        assert!(Envelope::decode_for(&oob_bytes, Some(tag)).is_err());

        let chunk = Envelope {
            tag,
            body: Body::TreeChunk {
                tree_hash: [0xAB; 32],
                chunk_idx: 1,
                chunk_count: 2,
                data: vec![0xEE; 17],
            },
        };
        let chunk_bytes = chunk.encode().unwrap();
        assert_eq!(chunk_bytes.len(), 1 + 16 + 32 + 2 + 2 + 17);
        assert_eq!(Envelope::decode(&chunk_bytes).unwrap(), Some(chunk));
        assert!(Envelope::decode_for(&chunk_bytes, Some(tag)).is_err());

        // Malformed OOB metadata and chunk indices are rejected.
        let mut bad_oob = oob_bytes.clone();
        // Overwrite chunk_count = 0 (offset: 1 + 16 + (1+16) + (1+16) + 244 + 32 = 327).
        bad_oob[327] = 0;
        bad_oob[328] = 0;
        assert!(Envelope::decode(&bad_oob).is_err());
        let mut bad_chunk = chunk_bytes.clone();
        // chunk_idx = 2 == chunk_count (offset: 1 + 16 + 32 = 49).
        bad_chunk[49] = 0;
        bad_chunk[50] = 2;
        assert!(Envelope::decode(&bad_chunk).is_err());
        let oversized_chunk = [
            head(TREE_CHUNK),
            vec![0xAB; 32],
            0u16.to_be_bytes().to_vec(),
            1u16.to_be_bytes().to_vec(),
            vec![1u8; MAX_TREE_CHUNK + 1],
        ]
        .concat();
        assert!(Envelope::decode(&oversized_chunk).is_err());
        // Truncations and wrong paths are refused.
        assert!(Envelope::decode_for(&[], None).is_err());
        assert!(Envelope::decode_for(&head(KNOCK)[..10], None).is_err());
        assert!(Envelope::decode_for(&[COMMIT], Some(tag)).is_err());
        assert!(Envelope::decode_for(&[COMMIT, WF_RAW], Some(tag)).is_err());
        assert!(
            Envelope::decode_for(&[head(WELCOME), vec![2], vec![1; 16]].concat(), None).is_err()
        );
        let full = welcome_bytes();
        assert!(Envelope::decode_for(&full[..full.len() - 2], None).is_err());
        assert!(Envelope::decode_for(&full, Some(tag)).is_err());
    }

    fn welcome_bytes() -> Vec<u8> {
        Envelope {
            tag: GroupTag([3; 16]),
            body: Body::Welcome {
                roots: vec![NodeId([1; 16])],
                mailboxes: vec![],
                subscribe: Box::new(cap(Right::Subscribe)),
                publish: Box::new(cap(Right::Publish)),
                welcome: vec![0xCC],
            },
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn plaintext_layout() {
        let t = Plain::Text {
            id: [1, 2, 3, 4, 5, 6, 7, 8],
            text: "hé".into(),
        };
        let want = [&[TEXT][..], &[1, 2, 3, 4, 5, 6, 7, 8], "hé".as_bytes()].concat();
        assert_eq!(t.encode(), want);
        assert_eq!(Plain::decode(&want).unwrap(), Some(t));
        let a = Plain::Ack { id: [9; 8] };
        assert_eq!(a.encode(), [&[ACK][..], &[9; 8]].concat());
        assert_eq!(Plain::decode(&a.encode()).unwrap(), Some(a));
        assert!(Plain::decode(&[]).is_err());
        assert!(Plain::decode(&[TEXT, 1, 2]).is_err(), "short id");
        assert!(
            Plain::decode(&[ACK, 0, 0, 0, 0, 0, 0, 0, 0, 1]).is_err(),
            "an ack with a body is malformed"
        );
        assert!(Plain::decode(&[TEXT, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF]).is_err());
        // Other types are ignored, whatever follows.
        assert_eq!(Plain::decode(&[9, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap(), None);
        assert_eq!(Plain::decode(&[0xFF]).unwrap(), None);
    }

    #[test]
    fn migrate_offer_and_migrated_layouts_and_validation() {
        let old_tag = GroupTag([1; 16]);
        let new_tag = GroupTag([2; 16]);
        let new_admin = NodeId([3; 16]);
        let secret = [4; 16];

        // Body::MigrateOffer roundtrip & path check.
        let offer = Envelope {
            tag: old_tag,
            body: Body::MigrateOffer {
                new_tag,
                secret,
                reason: MIGRATE_REASON_BACKUP_RESTORE,
                group_type: GroupType::PostQuantum,
            },
        };
        assert!(offer.by_unicast());
        let enc = offer.encode().unwrap();
        assert_eq!(enc.len(), 52);
        assert_eq!((enc[17], enc[51]), (2, 1));
        assert_eq!(Envelope::decode_for(&enc, None).unwrap(), Some(offer));
        // Wrong path (published on group) refused.
        assert!(Envelope::decode_for(&enc, Some(old_tag)).is_err());
        // Formats other than this one, the earlier 0x01 too, are ignored.
        for format in [0x01, 0x03] {
            let mut other = enc.clone();
            other[17] = format;
            assert_eq!(Envelope::decode_for(&other, None).unwrap(), None);
        }
        let mut unknown_type = enc.clone();
        unknown_type[51] = 2;
        assert!(Envelope::decode_for(&unknown_type, None).is_err());
        // Trailing bytes, same tag, zero secret, bad reason refused.
        assert!(Envelope::decode_for(&[&enc[..], &[0]].concat(), None).is_err());
        let mut same_tag = enc.clone();
        same_tag[18..34].copy_from_slice(&old_tag.0);
        assert!(Envelope::decode_for(&same_tag, None).is_err());
        let mut zero_sec = enc.clone();
        zero_sec[34..50].fill(0);
        assert!(Envelope::decode_for(&zero_sec, None).is_err());
        let mut admin_lost_offer = enc.clone();
        admin_lost_offer[50] = MIGRATE_REASON_ADMIN_LOST;
        assert_eq!(
            Envelope::decode_for(&admin_lost_offer, None).unwrap(),
            Some(Envelope {
                tag: old_tag,
                body: Body::MigrateOffer {
                    new_tag,
                    secret,
                    reason: MIGRATE_REASON_ADMIN_LOST,
                    group_type: GroupType::PostQuantum,
                },
            })
        );
        let mut bad_reason = enc.clone();
        bad_reason[50] = 3;
        assert!(Envelope::decode_for(&bad_reason, None).is_err());

        // Plain::Migrated roundtrip & validation.
        let mig = Plain::Migrated {
            id: [7; 8],
            new_tag,
            new_admin,
            secret,
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::PostQuantum,
        };
        let raw = mig.encode();
        assert_eq!(raw.len(), 60);
        assert_eq!((raw[9], raw[59]), (2, 1));
        assert_eq!(Plain::decode(&raw).unwrap(), Some(mig));
        for format in [0x01, 0x03] {
            let mut other = raw.clone();
            other[9] = format;
            assert_eq!(Plain::decode(&other).unwrap(), None);
        }
        let mut unknown_type = raw.clone();
        unknown_type[59] = 2;
        assert!(Plain::decode(&unknown_type).is_err());
        // Wrong length, zero secret, bad reason refused.
        assert!(Plain::decode(&raw[..raw.len() - 1]).is_err());
        let mut zero_plain_sec = raw.clone();
        zero_plain_sec[42..58].fill(0);
        assert!(Plain::decode(&zero_plain_sec).is_err());
        let mut bad_plain_reason = raw.clone();
        bad_plain_reason[58] = MIGRATE_REASON_BACKUP_RESTORE;
        assert!(Plain::decode(&bad_plain_reason).is_err());
    }

    #[test]
    fn group_meta_layout_and_validation() {
        for meta in [
            GroupMeta {
                version: 1,
                name: "Field Ops".into(),
                avatar: GroupAvatar::None,
            },
            GroupMeta {
                version: 2,
                name: "".into(),
                avatar: GroupAvatar::None,
            },
            GroupMeta {
                version: 3,
                name: "North Ridge".into(),
                avatar: GroupAvatar::Icon { color: 4, icon: 3 },
            },
            GroupMeta {
                version: 4,
                name: "Camp".into(),
                avatar: GroupAvatar::Emoji {
                    color: 2,
                    emoji: "🏕️".into(),
                },
            },
            GroupMeta {
                version: 5,
                name: "Color Only".into(),
                avatar: GroupAvatar::Icon { color: 7, icon: 0 },
            },
            // Unrecognized color/icon IDs decode cleanly for forward compatibility.
            GroupMeta {
                version: 6,
                name: "Future".into(),
                avatar: GroupAvatar::Icon {
                    color: 99,
                    icon: 250,
                },
            },
        ] {
            meta.validate().unwrap();
            let plain = Plain::GroupMeta {
                id: [1, 2, 3, 4, 5, 6, 7, 8],
                meta: Box::new(meta.clone()),
            };
            let wire = plain.encode();
            assert_eq!(wire[0], GROUP_META);
            assert_eq!(wire[9], GROUP_META_FORMAT_V1);
            assert_eq!(Plain::decode(&wire).unwrap(), Some(plain));
            // Trailing bytes are refused.
            let mut trailing = wire.clone();
            trailing.push(0);
            assert!(Plain::decode(&trailing).is_err());
        }

        // Unknown format byte is ignored cleanly (forward compatibility).
        let mut future = vec![GROUP_META];
        future.extend_from_slice(&[9; 8]);
        future.push(0x02);
        future.extend_from_slice(b"future v2");
        assert_eq!(Plain::decode(&future).unwrap(), None);

        // Malformed bodies are refused.
        assert!(Plain::decode(&[GROUP_META, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        // version == 0
        let zero_ver = GroupMeta {
            version: 0,
            name: "bad".into(),
            avatar: GroupAvatar::None,
        };
        assert!(zero_ver.validate().is_err());
        assert!(GroupMeta::decode_body(&zero_ver.encode_body()).is_err());
        // Name > 64 bytes, untrimmed, or control characters
        for bad_name in [
            " leading",
            "trailing ",
            "line\nbreak",
            "tab\there",
            &"x".repeat(MAX_GROUP_NAME_BYTES + 1),
        ] {
            let m = GroupMeta {
                version: 1,
                name: bad_name.into(),
                avatar: GroupAvatar::None,
            };
            assert!(m.validate().is_err(), "{bad_name:?}");
            assert!(GroupMeta::decode_body(&m.encode_body()).is_err());
        }
        // Invalid avatars: empty emoji, whitespace emoji, >32 B emoji, Icon(0, 0), unknown kind
        for bad_avatar in [
            GroupAvatar::Emoji {
                color: 1,
                emoji: "".into(),
            },
            GroupAvatar::Emoji {
                color: 1,
                emoji: "a b".into(),
            },
            GroupAvatar::Emoji {
                color: 1,
                emoji: "a\nb".into(),
            },
            GroupAvatar::Emoji {
                color: 1,
                emoji: "😀".repeat(9), // 36 bytes > 32
            },
            GroupAvatar::Icon { color: 0, icon: 0 },
        ] {
            assert!(bad_avatar.validate().is_err(), "{bad_avatar:?}");
            let m = GroupMeta {
                version: 1,
                name: "ok".into(),
                avatar: bad_avatar,
            };
            assert!(GroupMeta::decode_body(&m.encode_body()).is_err());
        }
        let mut bad_kind = GroupMeta {
            version: 1,
            name: "ok".into(),
            avatar: GroupAvatar::None,
        }
        .encode_body();
        *bad_kind.last_mut().unwrap() = 3;
        assert!(GroupMeta::decode_body(&bad_kind).is_err());
    }

    #[test]
    fn attachment_layout_and_validation() {
        #[cfg(feature = "blobs")]
        {
            assert_eq!(BLOB_CHUNK_PLAIN_LEN, crate::blob::CHUNK_PLAIN_LEN as u64);
            assert_eq!(
                BLOB_TAG_LEN,
                (crate::blob::CHUNK_CIPHER_LEN - crate::blob::CHUNK_PLAIN_LEN) as u64
            );
            assert_eq!(MIN_BLOB_CIPHER_LEN, crate::blob::MIN_CIPHER_LEN);
            assert_eq!(MAX_BLOB_CIPHER_LEN, crate::blob::MAX_CIPHER_LEN);
            assert_eq!(BLOB_MIN_PADDED_PLAIN_LEN, crate::blob::MIN_PADDED_PLAIN_LEN);
            assert_eq!(BLOB_MAX_PLAIN_LEN, crate::blob::MAX_PLAIN_LEN);
            assert_eq!(ATTACHMENT_FORMAT_V1, crate::blob::BLOB_FORMAT_V1);
            assert_eq!(ATTACHMENT_FORMAT_V2, crate::blob::BLOB_FORMAT_V2);
            for n in [
                0,
                1,
                16_384,
                16_385,
                65_536,
                65_537,
                16 * 1024 * 1024,
                16 * 1024 * 1024 + 1,
                BLOB_MAX_PLAIN_LEN,
                BLOB_MAX_PLAIN_LEN + 1,
            ] {
                assert_eq!(
                    blob_padded_plaintext_size(n),
                    crate::blob::padded_plaintext_size(n),
                    "bucket mismatch for n={n}"
                );
            }
        }

        // Legacy format 0x01 (unpadded) roundtrip and validation.
        let desc_v1 = AttachmentDescriptor {
            format: ATTACHMENT_FORMAT_V1,
            media_kind: MediaKind::Photo,
            mime: "image/webp".into(),
            blob_id: [0x11; 32],
            key: [0x22; 32],
            plaintext_size: 131_073, // 3 chunks (65536 + 65536 + 1)
            ciphertext_size: 131_073 + 3 * 16,
            width: 1920,
            height: 1080,
            duration_ms: 0,
            preview: vec![0xAA; 28],
            caption: "sunset 🌅".into(),
        };
        desc_v1.validate().unwrap();
        let plain_v1 = Plain::Attachment {
            id: [1, 2, 3, 4, 5, 6, 7, 8],
            attachment: Box::new(desc_v1.clone()),
        };
        let encoded_v1 = plain_v1.encode();
        assert_eq!(encoded_v1[0], ATTACHMENT);
        assert_eq!(&encoded_v1[1..9], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(encoded_v1[9], ATTACHMENT_FORMAT_V1);
        assert_eq!(Plain::decode(&encoded_v1).unwrap(), Some(plain_v1));

        // Format 0x02 (bucket-padded): 131,073 B pads to 262,144 B (4 chunks of 64 KiB).
        let desc = AttachmentDescriptor {
            format: ATTACHMENT_FORMAT_V2,
            ciphertext_size: 262_144 + 4 * 16,
            ..desc_v1.clone()
        };
        desc.validate().unwrap();
        let plain = Plain::Attachment {
            id: [1, 2, 3, 4, 5, 6, 7, 8],
            attachment: Box::new(desc.clone()),
        };
        let encoded = plain.encode();
        assert_eq!(encoded[0], ATTACHMENT);
        assert_eq!(&encoded[1..9], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(encoded[9], ATTACHMENT_FORMAT_V2);
        assert_eq!(Plain::decode(&encoded).unwrap(), Some(plain));

        // Unpadded ciphertext_size under format 0x02 is rejected, and padded under 0x01 is rejected.
        let mut v2_with_v1_size = desc_v1.clone();
        v2_with_v1_size.format = ATTACHMENT_FORMAT_V2;
        assert!(v2_with_v1_size.validate().is_err());
        let mut v1_with_v2_size = desc.clone();
        v1_with_v2_size.format = ATTACHMENT_FORMAT_V1;
        assert!(v1_with_v2_size.validate().is_err());

        // Unknown format byte (> 0x02 or 0x00) is ignored for forward compatibility (spec/media.md §3).
        for unknown_fmt in [0x00u8, 0x03, 0xFF] {
            let mut future = vec![ATTACHMENT];
            future.extend_from_slice(&[9; 8]);
            future.push(unknown_fmt);
            future.extend_from_slice(b"future fields");
            assert_eq!(Plain::decode(&future).unwrap(), None);
        }

        // Empty body is malformed.
        assert!(Plain::decode(&[ATTACHMENT, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());

        // Trailing bytes are refused.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(Plain::decode(&trailing).is_err());

        // Unknown media_kind is refused.
        let mut bad_kind = encoded.clone();
        bad_kind[10] = 4;
        assert!(Plain::decode(&bad_kind).is_err());

        // Invalid MIME: empty, uppercase, whitespace, control, >64.
        for bad_mime in [
            "",
            "Image/webp",
            "image/ webp",
            "image/\nwebp",
            &"a".repeat(MAX_MIME_LEN + 1),
        ] {
            let mut d = desc.clone();
            d.mime = bad_mime.into();
            assert!(d.validate().is_err(), "mime {bad_mime:?} should fail");
            let mut raw = vec![ATTACHMENT];
            raw.extend_from_slice(&[1; 8]);
            raw.extend_from_slice(&d.encode_body());
            assert!(Plain::decode(&raw).is_err());
        }

        // Size & length-invariant violations.
        let mut zero_plain = desc.clone();
        zero_plain.plaintext_size = 0;
        zero_plain.ciphertext_size = 16_400;
        assert!(zero_plain.validate().is_err());

        let mut wrong_cipher = desc.clone();
        wrong_cipher.ciphertext_size += 1;
        assert!(wrong_cipher.validate().is_err());

        let mut over_max = desc.clone();
        over_max.plaintext_size = MAX_BLOB_CIPHER_LEN;
        over_max.ciphertext_size = MAX_BLOB_CIPHER_LEN;
        assert!(over_max.validate().is_err());

        // Preview and caption bounds.
        let mut long_preview = desc.clone();
        long_preview.preview = vec![0; MAX_PREVIEW_LEN + 1];
        assert!(long_preview.validate().is_err());

        let mut long_caption = desc.clone();
        long_caption.caption = "x".repeat(MAX_CAPTION_LEN + 1);
        assert!(long_caption.validate().is_err());

        // Typical caption-less photo descriptor fits comfortably in 2 LoRa frames.
        let mut compact = desc;
        compact.caption.clear();
        let compact_plain = Plain::Attachment {
            id: [0; 8],
            attachment: Box::new(compact),
        };
        assert!(compact_plain.encode().len() <= 145);
    }

    #[test]
    fn offer_layout() {
        let o = Offer {
            group_type: GroupType::PostQuantum,
            admin: NodeId([1; 16]),
            tag: GroupTag([2; 16]),
            secret: [9; 16],
            expires: 0x0102_0304,
        };
        let s = o.encode();
        let raw = [
            vec![1],
            vec![1; 16],
            vec![2; 16],
            vec![9; 16],
            vec![1, 2, 3, 4],
        ]
        .concat();
        assert_eq!(
            s,
            format!("chat2:{}", data_encoding::BASE32_NOPAD.encode(&raw))
        );
        assert_eq!(s.len(), 6 + 85, "53 bytes, unpadded base32");
        assert_eq!(Offer::decode(&s).unwrap(), o);
        let short = format!("chat2:{}", data_encoding::BASE32_NOPAD.encode(&raw[..52]));
        assert!(Offer::decode(&short).is_err());
        assert!(Offer::decode("chat3:AAAA").is_err());
        let encoded = |raw: &[u8]| data_encoding::BASE32_NOPAD.encode(raw);
        let unknown_type = [&[2], &raw[1..]].concat();
        assert!(Offer::decode(&format!("chat2:{}", encoded(&unknown_type))).is_err());
        // An offer from before group types says what to do about it.
        let old = Offer::decode(&format!("chat1:{}", encoded(&raw[1..]))).unwrap_err();
        assert!(old.to_string().contains("older version"), "{old}");
        assert_ne!(o.proof(NodeId([5; 16])), o.proof(NodeId([6; 16])));
    }

    #[test]
    fn group_mailboxes_layout_validation_and_welcome_bounds() {
        let mb1 = NodeId([0x11; 16]);
        let mb2 = NodeId([0x22; 16]);
        let gm = GroupMailboxes {
            version: 3,
            mailboxes: vec![mb2, mb1],
        };
        gm.validate().unwrap();
        let plain = Plain::GroupMailboxes {
            id: [1, 2, 3, 4, 5, 6, 7, 8],
            mailboxes: Box::new(gm),
        };
        let encoded = plain.encode();
        assert_eq!(encoded[0], GROUP_MAILBOXES);
        assert_eq!(&encoded[1..9], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(encoded[9], GROUP_MAILBOXES_FORMAT_V1);
        assert_eq!(encoded.len(), 1 + 8 + 1 + 4 + 1 + 32);
        assert_eq!(Plain::decode(&encoded).unwrap(), Some(plain));

        // Empty list is valid (off-grid transition).
        let empty = Plain::GroupMailboxes {
            id: [9; 8],
            mailboxes: Box::new(GroupMailboxes {
                version: 1,
                mailboxes: vec![],
            }),
        };
        assert_eq!(Plain::decode(&empty.encode()).unwrap(), Some(empty));

        // 8 distinct mailboxes is valid; 9 is refused.
        let eight: Vec<NodeId> = (1..=8u8).map(|i| NodeId([i; 16])).collect();
        let max_gm = Plain::GroupMailboxes {
            id: [0; 8],
            mailboxes: Box::new(GroupMailboxes {
                version: 1,
                mailboxes: eight,
            }),
        };
        assert_eq!(max_gm.encode().len(), 1 + 8 + 1 + 4 + 1 + 128);
        assert_eq!(Plain::decode(&max_gm.encode()).unwrap(), Some(max_gm));

        let nine: Vec<NodeId> = (1..=9u8).map(|i| NodeId([i; 16])).collect();
        assert!(
            GroupMailboxes {
                version: 1,
                mailboxes: nine.clone(),
            }
            .validate()
            .is_err()
        );
        let raw_nine = Plain::GroupMailboxes {
            id: [0; 8],
            mailboxes: Box::new(GroupMailboxes {
                version: 1,
                mailboxes: nine,
            }),
        }
        .encode();
        assert!(Plain::decode(&raw_nine).is_err());

        // Duplicates, version == 0, empty body, trailing bytes are refused.
        let raw_dup = Plain::GroupMailboxes {
            id: [0; 8],
            mailboxes: Box::new(GroupMailboxes {
                version: 1,
                mailboxes: vec![mb1, mb1],
            }),
        }
        .encode();
        assert!(Plain::decode(&raw_dup).is_err());

        let raw_v0 = Plain::GroupMailboxes {
            id: [0; 8],
            mailboxes: Box::new(GroupMailboxes {
                version: 0,
                mailboxes: vec![mb1],
            }),
        }
        .encode();
        assert!(Plain::decode(&raw_v0).is_err());

        assert!(Plain::decode(&[GROUP_MAILBOXES, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(Plain::decode(&trailing).is_err());

        // Unknown format byte is ignored for forward compatibility.
        let mut future = vec![GROUP_MAILBOXES];
        future.extend_from_slice(&[5; 8]);
        future.push(0x02);
        future.extend_from_slice(b"future");
        assert_eq!(Plain::decode(&future).unwrap(), None);

        // Unknown future plain type is ignored cleanly.
        assert_eq!(
            Plain::decode(&[9, 1, 2, 3, 4, 5, 6, 7, 8, 1]).unwrap(),
            None
        );

        // Welcome & WelcomeOob refuse >8 or duplicate mailboxes on encode & decode.
        let tag = GroupTag([0xAA; 16]);
        let key = identity::NodeKey::from_secret([0x44; 32]);
        let cap = mesh_core::msg::Capability::issue_with(
            &crate::crypto::KeySigner(&key),
            1,
            NodeId([0x55; 16]),
            mesh_core::msg::Right::Subscribe,
            1,
        );
        let bad_dup_welcome = Envelope {
            tag,
            body: Body::Welcome {
                roots: vec![NodeId([0x01; 16])],
                mailboxes: vec![mb1, mb1],
                subscribe: Box::new(cap.clone()),
                publish: Box::new(cap.clone()),
                welcome: vec![0xAB],
            },
        };
        assert!(bad_dup_welcome.encode().is_err());
        let bad_oob = Envelope {
            tag,
            body: Body::WelcomeOob {
                roots: vec![NodeId([0x01; 16])],
                mailboxes: (1..=9u8).map(|i| NodeId([i; 16])).collect(),
                subscribe: Box::new(cap.clone()),
                publish: Box::new(cap.clone()),
                tree_hash: [0xCC; 32],
                chunk_count: 1,
                tree_cipher_len: 32,
                welcome: vec![0xAB],
            },
        };
        assert!(bad_oob.encode().is_err());

        // Wire decode also rejects crafted duplicate/over-8 Welcome.
        let mut crafted = vec![WELCOME];
        crafted.extend_from_slice(&tag.0);
        crafted.push(1);
        crafted.extend_from_slice(&[0x01; 16]);
        crafted.push(2);
        crafted.extend_from_slice(&mb1.0);
        crafted.extend_from_slice(&mb1.0);
        crafted.extend_from_slice(&cap.encode());
        crafted.extend_from_slice(&cap.encode());
        crafted.push(0xAB);
        assert!(Envelope::decode_for(&crafted, None).is_err());
    }

    #[test]
    fn reaction_roundtrip_and_bounds() {
        let target_src = NodeId([0xAB; 16]);
        let target_msg_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        // Standard add, multi-codepoint ZWJ emoji (25 bytes), and empty removal.
        for (version, emoji) in [(1, "👍"), (2, "👨‍👩‍👧‍👦"), (3, "")] {
            let plain = Plain::Reaction {
                id: [0x99; 8],
                reaction: Box::new(ReactionPayload {
                    target_src,
                    target_msg_id,
                    version,
                    emoji: emoji.into(),
                }),
            };
            let encoded = plain.encode();
            assert_eq!(Plain::decode(&encoded).unwrap(), Some(plain));
        }

        // Unknown format byte is ignored for forward compatibility.
        let mut future = vec![REACTION];
        future.extend_from_slice(&[5; 8]);
        future.push(0x02);
        future.extend_from_slice(b"future");
        assert_eq!(Plain::decode(&future).unwrap(), None);

        // Empty body (no format byte) is refused.
        assert!(Plain::decode(&[REACTION, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());

        // Invalid bodies: version == 0, >32 bytes, whitespace, control chars, trailing bytes.
        let bad_payloads = [
            ReactionPayload {
                target_src,
                target_msg_id,
                version: 0,
                emoji: "👍".into(),
            },
            ReactionPayload {
                target_src,
                target_msg_id,
                version: 1,
                emoji: "😀".repeat(9), // 36 bytes > 32
            },
            ReactionPayload {
                target_src,
                target_msg_id,
                version: 1,
                emoji: "👍 🔥".into(),
            },
            ReactionPayload {
                target_src,
                target_msg_id,
                version: 1,
                emoji: "👍\n".into(),
            },
        ];
        for bad in bad_payloads {
            assert!(bad.validate().is_err());
            let raw = Plain::Reaction {
                id: [1; 8],
                reaction: Box::new(bad),
            }
            .encode();
            assert!(Plain::decode(&raw).is_err());
        }

        // Trailing bytes and truncated body are refused.
        let mut trailing = Plain::Reaction {
            id: [2; 8],
            reaction: Box::new(ReactionPayload {
                target_src,
                target_msg_id,
                version: 1,
                emoji: "🔥".into(),
            }),
        }
        .encode();
        trailing.push(0);
        assert!(Plain::decode(&trailing).is_err());
        assert!(Plain::decode(&trailing[..trailing.len() - 3]).is_err());
    }

    #[test]
    fn update_proposal_and_commit_bundle_roundtrip_and_bounds() {
        let tag = GroupTag([0x42; 16]);
        let fake_mls = |epoch: u64, tail: &[u8]| {
            let mut m = Vec::with_capacity(29 + tail.len());
            m.extend_from_slice(&[0x00, 0x01, 0x00, 0x02, 16]);
            m.extend_from_slice(&tag.0);
            m.extend_from_slice(&epoch.to_be_bytes());
            m.extend_from_slice(tail);
            m
        };

        // UpdateProposal round-trip (unicast-only, compressed header).
        let prop1 = fake_mls(7, b"update-proposal-1");
        let up_env = Envelope {
            tag,
            body: Body::UpdateProposal { msg: prop1.clone() },
        };
        assert!(up_env.by_unicast());
        let enc = up_env.encode().unwrap();
        assert_eq!(enc[0], UPDATE_PROPOSAL);
        // Header compressed: 1 (type) + 16 (tag) + 1 (wf) + 1 (epoch varint) + tail.
        assert_eq!(enc.len(), 1 + 16 + 2 + b"update-proposal-1".len());
        assert_eq!(Envelope::decode_for(&enc, None).unwrap(), Some(up_env));
        // Refused on group path.
        assert!(Envelope::decode_for(&enc, Some(tag)).is_err());

        // Oversized UpdateProposal (> MAX_UPDATE_PROPOSAL_BYTES) rejected on encode & decode.
        let big = fake_mls(7, &vec![0xAA; MAX_UPDATE_PROPOSAL_BYTES - 28]);
        assert_eq!(big.len(), MAX_UPDATE_PROPOSAL_BYTES + 1);
        assert!(
            Envelope {
                tag,
                body: Body::UpdateProposal { msg: big },
            }
            .encode()
            .is_err()
        );
        let mut big_wire = vec![UPDATE_PROPOSAL];
        big_wire.extend_from_slice(&tag.0);
        big_wire.push(WF_RAW);
        big_wire.extend_from_slice(&vec![0xBB; MAX_UPDATE_PROPOSAL_BYTES + 1]);
        assert!(Envelope::decode_for(&big_wire, None).is_err());

        // CommitBundle round-trip (group-only, multiple compressed proposals + commit).
        let prop2 = fake_mls(7, b"update-proposal-2");
        let commit = fake_mls(7, b"commit-with-update-path");
        let cb_env = Envelope {
            tag,
            body: Body::CommitBundle {
                proposals: vec![prop1.clone(), prop2.clone()],
                commit: commit.clone(),
            },
        };
        assert!(!cb_env.by_unicast());
        let cb_enc = cb_env.encode().unwrap();
        assert_eq!(cb_enc[0], COMMIT_BUNDLE);
        assert_eq!(
            Envelope::decode_for(&cb_enc, Some(tag)).unwrap(),
            Some(cb_env)
        );
        // Refused on unicast path.
        assert!(Envelope::decode_for(&cb_enc, None).is_err());

        // proposal_count == 0 or > MAX_BUNDLED_PROPOSALS rejected.
        assert!(
            Envelope {
                tag,
                body: Body::CommitBundle {
                    proposals: vec![],
                    commit: commit.clone(),
                },
            }
            .encode()
            .is_err()
        );
        assert!(
            Envelope {
                tag,
                body: Body::CommitBundle {
                    proposals: vec![prop1.clone(); MAX_BUNDLED_PROPOSALS + 1],
                    commit: commit.clone(),
                },
            }
            .encode()
            .is_err()
        );
        assert!(Envelope::decode_for(&[COMMIT_BUNDLE, 0, WF_RAW, 1], Some(tag)).is_err());
        assert!(
            Envelope::decode_for(
                &[COMMIT_BUNDLE, (MAX_BUNDLED_PROPOSALS + 1) as u8, 0, 1, 1],
                Some(tag)
            )
            .is_err()
        );
        // Truncated commit bundle (missing trailing commit) rejected.
        let mut no_commit = vec![COMMIT_BUNDLE, 1, 0, 2, WF_RAW, 0x99];
        assert!(Envelope::decode_for(&no_commit, Some(tag)).is_err());
        // Zero-length proposal rejected.
        no_commit = vec![COMMIT_BUNDLE, 1, 0, 0, WF_RAW, 0x99];
        assert!(Envelope::decode_for(&no_commit, Some(tag)).is_err());
    }
}
