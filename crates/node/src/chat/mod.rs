//! The reference conversation app: MLS over the node's network, as a
//! one-shot CLI with its own durable state (`chat.db`).
//!
//! Every MLS state transition commits in one `chat.db` transaction together
//! with what it produced (exact Commit/Welcome bytes as outbox actions) and
//! its bookkeeping. Only after the commit are actions executed against the
//! daemon, in order, each deleted once the daemon acknowledges it; every
//! command first drains what a crashed run left. Actions run at least once;
//! each carries an idempotency key, so their effects happen exactly once.
//! Inbound deliveries are acknowledged to the daemon only after the
//! transaction that processed them commits. A pending acknowledgment survives
//! a crash, and receipts for committed effects also absorb network and mailbox replays.
//!
//! Each sent `Text` has an `outgoing` row (spec/mls.md §4): where an ack
//! applies, a deadline from the daemon's `Sent.expires_s`, checked at each
//! `sync`, after which the same Text is sent again, up to
//! [`MAX_ATTEMPTS`].

pub mod envelope;
pub mod identity;
pub mod provider;
pub(crate) mod store;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use mesh_core::msg::{Capability, Crypto as _, Right};
use mesh_core::{GroupTag, MsgId, NodeId};
use openmls::ciphersuite::hash_ref::make_key_package_ref;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::storage::StorageProvider as _;
use openmls_traits::types::AeadType;
use rusqlite::{OptionalExtension as _, params};

use crate::app::{AppDelivery, Client, DeliveryMeta, Sent};
use crate::failpoint;
pub use envelope::{
    ATTACHMENT_FORMAT_V1, ATTACHMENT_FORMAT_V2, AttachmentDescriptor, GroupAvatar, GroupMailboxes,
    GroupMeta, GroupType, MAX_REACTION_EMOJI_BYTES, MIGRATE_REASON_ADMIN_HANDOFF,
    MIGRATE_REASON_ADMIN_LOST, MIGRATE_REASON_BACKUP_RESTORE, MediaKind, ReactionPayload,
    validate_reaction_emoji,
};
use envelope::{Body, Envelope, Offer, Plain};
use identity::{ChatIdentity, MlsSigner, credential, leaf_node_id};
use provider::Provider;
use store::Conversation;
pub use store::{MigrationNotice, WaitingJoin};

/// What a group's type decides (spec/mls.md §1). Everything else is the same.
impl GroupType {
    pub const fn suite(self) -> Ciphersuite {
        match self {
            Self::Classic => Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            Self::PostQuantum => Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
        }
    }

    fn of_suite(suite: Ciphersuite) -> Result<Self> {
        [Self::Classic, Self::PostQuantum]
            .into_iter()
            .find(|t| t.suite() == suite)
            .ok_or_else(|| anyhow!("no group type has ciphersuite {suite:?}"))
    }

    /// Most active members: keeps every single-member removal and
    /// leaf-replacement `UpdatePath` commit within
    /// [`crate::daemon::MAX_GROUP_PAYLOAD`] (16,338 bytes).
    pub const fn max_members(self) -> usize {
        match self {
            Self::Classic => 180,
            Self::PostQuantum => 8,
        }
    }

    /// Longest serialized MLS `LeafNode` taken from a KeyPackage, an `Update`
    /// proposal or an `UpdatePath` (blocks tree bloat).
    const fn max_leaf_bytes(self) -> usize {
        match self {
            Self::Classic => 256,
            Self::PostQuantum => 1536,
        }
    }

    /// Longest decompressed `Update` proposal (blocks RFC 9420 §6.3 padding
    /// bloat).
    const fn max_update_proposal_bytes(self) -> usize {
        match self {
            Self::Classic => 1024,
            Self::PostQuantum => envelope::MAX_UPDATE_PROPOSAL_BYTES,
        }
    }

    fn check_leaf_size(self, leaf: &LeafNode) -> Result<()> {
        let (len, max) = (leaf.tls_serialized_len(), self.max_leaf_bytes());
        ensure!(len <= max, "leaf node ({len} B) exceeds {max} bytes");
        Ok(())
    }

    fn check_update_proposal_size(self, msg: &[u8]) -> Result<()> {
        let (len, max) = (msg.len(), self.max_update_proposal_bytes());
        ensure!(len <= max, "update proposal ({len} B) exceeds {max} bytes");
        Ok(())
    }

    /// Whether a group of this type may be moved to one of type `new`
    /// (spec/mls.md §5).
    fn check_move_to(self, new: Self) -> Result<()> {
        ensure!(
            (self, new) != (Self::PostQuantum, Self::Classic),
            "a post-quantum group can't be moved to a classic one"
        );
        Ok(())
    }
}

/// Default lifetime (30 days) for re-home offers, matching mailbox retention
/// (spec/mls.md §5, spec/mailbox.md §4).
pub const DEFAULT_REHOME_OFFER_TTL_S: u32 = 30 * 24 * 3600;
/// Group messages from a future epoch kept per conversation.
pub const MAX_PENDING: usize = 256;
/// Per sender, and how far ahead / how long a pending message may wait.
const MAX_PENDING_PER_SENDER: usize = 32;
/// A member back from being away gets live messages before its mailbox pull
/// brings the commits it missed, so this covers more than reordering.
const MAX_EPOCHS_AHEAD: u64 = 32;
/// Highest `joined_epoch` accepted in a Welcome so `ours + MAX_EPOCHS_AHEAD`
/// always fits in a non-negative SQLite `INTEGER` (`i64`) without wrapping.
const MAX_JOINED_EPOCH: u64 = (i64::MAX as u64) - MAX_EPOCHS_AHEAD - 1;
/// Hard upper bound on `retry_pending` iterations per call (fail-safe).
const MAX_RETRY_PENDING_ITERS: usize = MAX_PENDING * 2 + 16;
const PENDING_MAX_AGE_S: u32 = 3600;
/// MLS keeps this many past epochs' secrets (late messages after a commit).
const MAX_PAST_EPOCHS: usize = 16;
/// RFC 9420 §6.3.1 `PrivateMessage` padding block size (bytes; spec/mls.md §1, §4).
///
/// OpenMLS zero-pads `PrivateMessageContent + 16 B AEAD tag` to a multiple of
/// `MLS_PADDING_SIZE`. At 104 bytes:
/// - `Ack` (9 B plaintext), short `Name` (1–8 B), and short `Text` (0–12 B) all
///   produce identical 104-byte ciphertexts (140 B `App` envelope for epochs
///   < 128, 141 B for epochs 128..16,383), fitting in one 233-byte LoRa frame
///   under `net` v5 `CompactRef` (92 B header);
/// - `MAX_TEXT_BYTES` (16,000 B) stays well within `MAX_GROUP_PAYLOAD` (16,338 B);
/// - classic and post-quantum `UpdateProposal`s stay within their limits.
pub const MLS_PADDING_SIZE: usize = 104;
/// Out-of-order application messages tolerated per sender (a long
/// partition delivers replayed messages late, from several nodes).
const OUT_OF_ORDER: u32 = 64;
/// Attempts at a `Text` before it is "not delivered" (spec/mls.md §4).
pub const MAX_ATTEMPTS: u32 = 3;
/// Bounded backoff intervals (seconds) for periodic `Join` retries to active
/// unconfirmed mailboxes on open admin conversations: 1m → 5m → 15m → 1h
/// (spec/mls.md §5).
const MAILBOX_JOIN_BACKOFF_S: &[u32] = &[60, 300, 900, 3600];
/// Shortened retry delay (seconds) applied to pending outgoing messages with
/// retries remaining when a mailbox confirms serving via `JoinAck`, so
/// messages that raced with `Join` + `Subscribe` retry promptly instead of
/// waiting out `msg_ttl_s` (spec/mls.md §5).
const JOIN_ACK_FAST_RETRY_S: u32 = 2;
/// Maximum UTF-8 byte length of a `Text` body (spec/mls.md §4): leaves
/// headroom for MLS encryption, envelope framing, and epoch varint growth on
/// retries within [`crate::daemon::MAX_GROUP_PAYLOAD`] (16,338 bytes).
pub const MAX_TEXT_BYTES: usize = 16_000;
/// Base time interval between automatic member/admin PCS leaf-key rotations
/// (7 days, jittered over `[100%, 150%]`; spec/mls.md §6).
pub const PCS_INTERVAL_S: u32 = 7 * 24 * 3600;
/// Sent application message threshold triggering automatic PCS leaf-key
/// rotation (spec/mls.md §6).
pub const PCS_MSG_THRESHOLD: u32 = 200;
/// Base backoff (6 hours, doubling per retry) for automatically re-sending an
/// unacknowledged `UpdateProposal` in the same epoch (spec/mls.md §6).
pub const PCS_RETRY_BASE_S: u32 = 6 * 3600;
/// Maximum automatic re-sends of a pending `UpdateProposal` within one epoch.
pub const PCS_MAX_AUTO_RETRIES: u32 = 3;
/// Minimum per-member interval enforced by the admin between committed
/// `Update` proposals (1 hour; spec/mls.md §6).
pub const PCS_ADMIN_MIN_INTERVAL_S: u32 = 3600;
/// Jittered backoff bounds after a commit advances the epoch without
/// committing a member's pending `UpdateProposal` (prevents `O(M²/k)` storms).
const PCS_CROSSED_BACKOFF_MIN_S: u32 = 3600;
const PCS_CROSSED_BACKOFF_MAX_S: u32 = 6 * 3600;
/// MLS-Exporter label for out-of-band ratchet tree encryption (spec/mls.md §3).
const OOB_TREE_EXPORTER_LABEL: &str = "tycus-ratchet-tree-v1";
/// Maximum distinct `tree_hash` buckets kept in `welcome_staging` /
/// `tree_chunks` per joining group.
const MAX_STAGED_TREE_HASHES: usize = 2;
use crate::daemon::mailbox::{
    FULL, JOIN, JOIN_ACK, JOIN_ACK_LEN, JOIN_REFUSED, JOIN_REFUSED_LEN, REFUSED, REFUSED_LEN,
    STORED, STORED_LEN,
};

/// Trim and validate a device display name (spec/mls.md §4): 1 to 32 bytes
/// of UTF-8, not whitespace-only, with no control characters.
pub fn clean_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    envelope::validate_name(trimmed)?;
    Ok(trimmed.to_owned())
}

/// Trim and validate a shared group name (spec/mls.md §4): 0 to 64 bytes of
/// UTF-8, with no control characters. Empty means unnamed (auto-titled from
/// members).
pub fn clean_group_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    envelope::validate_group_name(trimmed)?;
    Ok(trimmed.to_owned())
}

/// A `Join` handing mailbox capability `cap` the group `tag`, rooted at
/// `roots` (spec/mailbox.md §3).
fn join(tag: GroupTag, roots: &[NodeId], cap: &Capability) -> Result<Vec<u8>> {
    let k = u8::try_from(roots.len())?;
    ensure!(k > 0, "a Join names at least one root");
    let mut p = [&[JOIN][..], &tag.0, &[k]].concat();
    for r in roots {
        p.extend_from_slice(&r.0);
    }
    p.extend_from_slice(&cap.encode());
    Ok(p)
}

/// Parse a mailbox's `JoinRefused` (reason full, carrying `Some(cap_version)`)
/// or legacy `Refused` for full (`None`) (spec/mailbox.md §2, §3).
fn parse_join_refused(del: &AppDelivery) -> Option<(GroupTag, Option<u32>)> {
    if del.group.is_some() {
        return None;
    }
    match del.payload.first() {
        Some(&JOIN_REFUSED) if del.payload.len() == JOIN_REFUSED_LEN && del.payload[21] == FULL => {
            let ver = u32::from_be_bytes(del.payload[17..21].try_into().ok()?);
            if ver == 0 {
                return None;
            }
            let tag = GroupTag(del.payload[1..17].try_into().ok()?);
            Some((tag, Some(ver)))
        }
        Some(&REFUSED) if del.payload.len() == REFUSED_LEN && del.payload[17] == FULL => {
            let tag = GroupTag(del.payload[1..17].try_into().ok()?);
            Some((tag, None))
        }
        _ => None,
    }
}

/// Parse a mailbox's `JoinAck` carrying `cap_version` (spec/mailbox.md §2, §3).
fn parse_join_ack(del: &AppDelivery) -> Option<(GroupTag, u32)> {
    if del.group.is_some() {
        return None;
    }
    if del.payload.first() != Some(&JOIN_ACK) || del.payload.len() != JOIN_ACK_LEN {
        return None;
    }
    let ver = u32::from_be_bytes(del.payload[17..21].try_into().ok()?);
    if ver == 0 {
        return None;
    }
    let tag = GroupTag(del.payload[1..17].try_into().ok()?);
    Some((tag, ver))
}

/// What the chat layer needs from the node daemon (its control socket).
pub trait Daemon {
    fn send_group(&mut self, tag: GroupTag, payload: Vec<u8>, idem: [u8; 16]) -> Result<Sent>;
    fn send_to(&mut self, dest: NodeId, payload: Vec<u8>, idem: [u8; 16]) -> Result<Sent>;
    fn issue_cap(
        &mut self,
        nonce: u32,
        node: NodeId,
        right: Right,
        version: u32,
    ) -> Result<Capability>;
    /// Subscribe to `tag`, passing the group's mailbox list.
    fn subscribe(
        &mut self,
        tag: GroupTag,
        roots: Vec<NodeId>,
        cap: Capability,
        mailboxes: Vec<NodeId>,
    ) -> Result<()>;
    /// Replace the mailbox list on an existing subscription for `tag`
    /// (spec/app.md §4).
    fn set_mailboxes(&mut self, tag: GroupTag, mailboxes: Vec<NodeId>) -> Result<()>;
    fn grant_publish(&mut self, cap: Capability) -> Result<()>;
    fn unsubscribe(&mut self, tag: GroupTag) -> Result<()>;
    fn revoke(
        &mut self,
        tag: GroupTag,
        nonce: u32,
        subject: NodeId,
        rights: Vec<Right>,
        version: u32,
    ) -> Result<()>;
    /// The oldest unacknowledged delivery, if any (no waiting).
    fn next(&mut self) -> Result<Option<AppDelivery>>;
    fn ack(&mut self, src: NodeId, msg_id: MsgId) -> Result<()>;
}

impl Daemon for Client {
    fn send_group(&mut self, tag: GroupTag, payload: Vec<u8>, idem: [u8; 16]) -> Result<Sent> {
        self.send_idem(tag, payload, Some(idem))
    }
    fn send_to(&mut self, dest: NodeId, payload: Vec<u8>, idem: [u8; 16]) -> Result<Sent> {
        Client::send_to(self, dest, payload, Some(idem))
    }
    fn issue_cap(
        &mut self,
        nonce: u32,
        node: NodeId,
        right: Right,
        version: u32,
    ) -> Result<Capability> {
        Client::issue_cap(self, nonce, node, right, version)
    }
    fn subscribe(
        &mut self,
        tag: GroupTag,
        roots: Vec<NodeId>,
        cap: Capability,
        mailboxes: Vec<NodeId>,
    ) -> Result<()> {
        Client::subscribe(self, tag, roots, Some(cap), mailboxes)
    }
    fn set_mailboxes(&mut self, tag: GroupTag, mailboxes: Vec<NodeId>) -> Result<()> {
        Client::set_mailboxes(self, tag, mailboxes)
    }
    fn grant_publish(&mut self, cap: Capability) -> Result<()> {
        Client::grant_publish(self, cap)
    }
    fn unsubscribe(&mut self, tag: GroupTag) -> Result<()> {
        Client::unsubscribe(self, tag)
    }
    fn revoke(
        &mut self,
        tag: GroupTag,
        nonce: u32,
        subject: NodeId,
        rights: Vec<Right>,
        version: u32,
    ) -> Result<()> {
        Client::revoke_in(self, tag, nonce, subject, rights, version)
    }
    fn next(&mut self) -> Result<Option<AppDelivery>> {
        Client::next(self, std::time::Duration::ZERO)
    }
    fn ack(&mut self, src: NodeId, msg_id: MsgId) -> Result<()> {
        Client::ack(self, src, msg_id)
    }
}

/// A durable step for the daemon, executed after its transaction commits.
impl Action {
    fn queue_mailbox_refresh(
        tx: &rusqlite::Connection,
        tag: GroupTag,
        dest: NodeId,
    ) -> Result<bool> {
        let action = Self::RefreshMailbox { tag, dest }.encode()?;
        let n = tx.execute(
            "INSERT INTO actions (op_id, body) SELECT ?1, ?2
             WHERE NOT EXISTS (SELECT 1 FROM actions WHERE body = ?2)",
            params![&random::<16>()[..], action],
        )?;
        Ok(n > 0)
    }

    /// Actions keep their order within a stream: a conversation's group
    /// traffic and capability installs, or the unicasts to one node.
    fn stream(&self) -> Vec<u8> {
        match self {
            Action::SendGroup { tag, .. }
            | Action::Subscribe { tag, .. }
            | Action::SetMailboxes { tag, .. }
            | Action::Unsubscribe { tag }
            | Action::Revoke { tag, .. } => [b"g".as_slice(), &tag.0].concat(),
            Action::GrantPublish { cap } => [b"g".as_slice(), &cap.tag().0].concat(),
            Action::SendTo { dest, .. } | Action::RefreshMailbox { dest, .. } => {
                [b"u".as_slice(), &dest.0].concat()
            }
        }
    }
}

/// An outstanding action, stored as a minicbor map (`actions.body`): a
/// field may be added with a default and an index is never reused; a
/// variant this build doesn't know is an error (results/migrations.md
/// §4). A capability is its spec bytes (spec/net.md).
#[derive(Clone, Debug, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub(crate) enum Action {
    #[n(0)]
    SendGroup {
        #[n(0)]
        tag: GroupTag,
        #[cbor(n(1), with = "minicbor::bytes")]
        payload: Vec<u8>,
    },
    #[n(1)]
    SendTo {
        #[n(0)]
        dest: NodeId,
        #[cbor(n(1), with = "minicbor::bytes")]
        payload: Vec<u8>,
    },
    #[n(2)]
    Subscribe {
        #[n(0)]
        tag: GroupTag,
        #[n(1)]
        roots: Vec<NodeId>,
        #[cbor(n(2), with = "cap_bytes")]
        cap: Capability,
        /// The group's mailboxes (spec/app.md, `Subscribe`).
        #[n(3)]
        mailboxes: Vec<NodeId>,
    },
    #[n(3)]
    GrantPublish {
        #[cbor(n(0), with = "cap_bytes")]
        cap: Capability,
    },
    #[n(4)]
    Unsubscribe {
        #[n(0)]
        tag: GroupTag,
    },
    #[n(5)]
    Revoke {
        #[n(0)]
        tag: GroupTag,
        #[n(1)]
        nonce: u32,
        #[n(2)]
        subject: NodeId,
        #[n(3)]
        rights: Vec<Right>,
        #[n(4)]
        version: u32,
    },
    /// An offline invitation can request a fresh Join after operator approval.
    #[n(6)]
    RefreshMailbox {
        #[n(0)]
        tag: GroupTag,
        #[n(1)]
        dest: NodeId,
    },
    /// Replace the mailbox list on an existing daemon subscription (spec/app.md §4).
    #[n(7)]
    SetMailboxes {
        #[n(0)]
        tag: GroupTag,
        #[n(1)]
        mailboxes: Vec<NodeId>,
    },
}

impl Action {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        Ok(minicbor::to_vec(self)?)
    }

    pub(crate) fn decode(b: &[u8]) -> Result<Self> {
        crate::persist::cbor_whole(b).context("decoding an action")
    }
}

/// A capability inside an action: its spec bytes, as a byte string.
mod cap_bytes {
    use mesh_core::msg::Capability;
    use minicbor::{Decoder, Encoder};

    pub fn encode<C, W: minicbor::encode::Write>(
        c: &Capability,
        e: &mut Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.bytes(&c.encode())?.ok()
    }

    pub fn decode<C>(
        d: &mut Decoder<'_>,
        _: &mut C,
    ) -> Result<Capability, minicbor::decode::Error> {
        Capability::decode(d.bytes()?).map_err(minicbor::decode::Error::message)
    }
}

/// (src, msg_id, envelope type, MLS bytes, delivery metadata) of a message
/// waiting for its epoch.
type PendingRow = (Vec<u8>, Vec<u8>, u8, Vec<u8>, Option<Vec<u8>>);

/// (src, msg_id, tag, sent by the admin) of a message aged out waiting
/// for its epoch.
type AgedRow = (Vec<u8>, Vec<u8>, Vec<u8>, bool);

/// An admin's group message from an epoch further ahead than a commit
/// could bring us to: refused, and its conversation is out of sync
/// (spec/mls.md §7).
#[derive(Debug)]
struct TooFarAhead(GroupTag);

impl std::fmt::Display for TooFarAhead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("epoch too far ahead")
    }
}

impl std::error::Error for TooFarAhead {}

/// An active emoji reaction attached to a chat message (spec/mls.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reaction {
    pub from: NodeId,
    pub emoji: String,
    /// When this node stored it, in Unix seconds by its own clock.
    pub at: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub src: NodeId,
    /// The message id (spec/mls.md §4).
    pub id: [u8; 8],
    pub text: String,
    /// Media attachment descriptor when this line is a `Plain::Attachment`
    /// (spec/media.md §3). `text` holds the attachment's caption.
    pub attachment: Option<AttachmentDescriptor>,
    /// When this node stored it, in Unix seconds by its own clock: when it
    /// sent the message, or when it received it (not the sender's time).
    pub at: u32,
    /// This node's own sends: where the message stands.
    pub delivery: Option<Delivery>,
    /// This node's own sends: how many network send attempts have been made.
    pub attempts: Option<u32>,
    /// Others' messages: how the delivery reached this node (live hop info or
    /// mailbox), when recorded.
    pub meta: Option<DeliveryMeta>,
    /// Active emoji reactions on this message, ordered chronologically by receipt.
    pub reactions: Vec<Reaction>,
}

/// Where a `Text` this node sent stands (spec/mls.md §4, delivery.md §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// No ack applies in its group: sent, and nothing more is known.
    Sent,
    /// Waiting for an ack; sent again if none comes by the deadline.
    Pending,
    /// The recipient acked it.
    Delivered,
    /// A mailbox the group lists stored it.
    Stored,
    /// No ack after the last attempt.
    NotDelivered,
}

impl Delivery {
    pub fn as_str(self) -> &'static str {
        match self {
            Delivery::Sent => "sent",
            Delivery::Pending => "pending",
            Delivery::Delivered => "delivered",
            Delivery::Stored => "stored",
            Delivery::NotDelivered => "not_delivered",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "sent" => Delivery::Sent,
            "pending" => Delivery::Pending,
            "delivered" => Delivery::Delivered,
            "stored" => Delivery::Stored,
            "not_delivered" => Delivery::NotDelivered,
            _ => bail!("unknown delivery state {s:?}"),
        })
    }
}

#[derive(Clone, Debug)]
pub struct ConvStatus {
    pub tag: GroupTag,
    pub group_type: GroupType,
    pub name: String,
    pub avatar: GroupAvatar,
    pub admin: NodeId,
    pub mailboxes: Vec<NodeId>,
    pub mailboxes_version: u32,
    /// Active listed mailboxes that have not yet confirmed serving via `JoinAck`
    /// or `Stored` since their current addition (admin only on open
    /// conversations; empty otherwise).
    pub unconfirmed_mailboxes: Vec<NodeId>,
    /// Mailboxes removed after refusing `Join` as full until dismissed or
    /// re-added (admin only on open conversations; empty otherwise).
    pub full_refused_mailboxes: Vec<NodeId>,
    pub epoch: u64,
    pub roster: Vec<NodeId>,
    /// Latest message/attachment timestamp (Unix seconds) sent by each member
    /// in this conversation, from local `history`.
    pub member_last_active: BTreeMap<NodeId, u32>,
    /// MLS epoch in which each active non-admin member's latest Welcome was
    /// issued (populated on the admin's device from `members`).
    pub member_welcome_epoch: BTreeMap<NodeId, u64>,
    pub closed: bool,
    pub pending: usize,
    /// Missed a commit for good: offer a rejoin ([`Chat::rejoin`]).
    pub out_of_sync: bool,
    /// Rejoin `Knock` already sent (e.g. after backup restore or manual
    /// [`Chat::rejoin`]); waiting for the admin's fresh `Welcome`.
    pub rejoining: bool,
    /// Asked to leave; waiting for the admin's commit ([`Chat::leave`]).
    pub leaving: bool,
    /// Own messages waiting for an ack, and those that got none.
    pub unacked: usize,
    pub not_delivered: usize,
    /// Others' messages after the last one the user has seen
    /// ([`Chat::mark_read`]); own messages never count.
    pub unread: usize,
    /// Earlier group tag replaced locally by this conversation (spec/mls.md §5).
    pub replaces_tag: Option<GroupTag>,
    /// Newer group tag that superseded this conversation locally (spec/mls.md §5).
    pub superseded_by: Option<GroupTag>,
    /// Local Unix seconds when `replaces_tag` was linked.
    pub rehomed_at: Option<u32>,
    /// Undismissed incoming migration notices for this conversation.
    pub pending_migrations: Vec<MigrationNotice>,
    /// Old-roster members invited via an active re-home offer who have not yet joined.
    pub pending_rehome_members: Vec<NodeId>,
    /// Unix seconds of the last completed PCS leaf-key rotation (or group join/create).
    pub last_pcs_at: u32,
    /// Whether this member currently has an uncommitted `UpdateProposal` pending
    /// in the current epoch.
    pub pcs_pending: bool,
}

/// One timeline entry returned by [`Chat::stitched_history`], spanning a
/// conversation and its locally superseded ancestors. Almost all elements are
/// `Message`; keep `Line` inline rather than boxing every message just to
/// shrink the rare `Moved` divider variant.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StitchedLine {
    Message {
        origin_tag: GroupTag,
        line: Line,
    },
    Moved {
        old_tag: GroupTag,
        new_tag: GroupTag,
        new_admin: NodeId,
        at: u32,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub processed: usize,
    /// Previously handled deliveries skipped or acknowledged again during recovery.
    pub duplicates: usize,
    pub dropped: usize,
    /// PCS commits or update proposals queued during this `sync` pass.
    pub pcs_actions: usize,
}

/// Summary of post-import chat recovery (spec/backup.md §5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreSummary {
    /// Admin-owned tags retained as closed history, including earlier archives.
    pub admin_archived: BTreeSet<GroupTag>,
    /// Non-admin tags superseded, or closed and not waiting to rejoin, whose
    /// daemon subscriptions must not be restored (e.g., backups taken while a
    /// deferred unsubscribe was pending).
    pub closed_member: BTreeSet<GroupTag>,
    /// Non-admin conversations, open or waiting to rejoin, queued for
    /// automatic re-`Knock`.
    pub member_rejoins: usize,
}

#[derive(Clone, Copy, Debug)]
struct MailboxJoinRetry {
    next_at: u32,
    attempts: usize,
}

pub struct Chat<I: ChatIdentity> {
    conn: rusqlite::Connection,
    id: I,
    /// `conn`'s change count when its write-ahead log was last emptied.
    wal_truncated_at: Option<u64>,
    _lock: std::fs::File,
    /// In-memory periodic `Join` backoff state for active unconfirmed mailboxes
    /// on open admin conversations.
    mailbox_join_retries: BTreeMap<(GroupTag, NodeId), MailboxJoinRetry>,
    /// Data directory (used for ephemeral encrypted scratch files during live backup).
    #[cfg(all(feature = "backup", feature = "at-rest"))]
    dir: std::path::PathBuf,
    /// Whether `chat.db` was opened with a SQLCipher key (spec/vault.md §4.2).
    #[cfg(all(feature = "backup", feature = "at-rest"))]
    encrypted: bool,
    /// Test hook: fail with an error at this point (the binary aborts at
    /// failpoints instead).
    pub crash_at: Option<&'static str>,
    /// Test hook: maximum encoded size of an inline `Welcome` before spilling
    /// the ratchet tree out of band (defaults to `MAX_UNICAST`).
    #[cfg(test)]
    pub(crate) inline_welcome_limit: usize,
    /// Test hook: maximum ciphertext slice per `TreeChunk` (defaults to
    /// `envelope::MAX_TREE_CHUNK`).
    #[cfg(test)]
    pub(crate) max_tree_chunk: usize,
    /// Test hooks: overridable PCS cadence & rate-limit parameters.
    #[cfg(test)]
    pub(crate) pcs_interval_s: u32,
    #[cfg(test)]
    pub(crate) pcs_msg_threshold: u32,
    #[cfg(test)]
    pub(crate) pcs_admin_min_interval_s: u32,
    #[cfg(test)]
    pub(crate) pcs_retry_base_s: u32,
}

/// A history line with its conversation and, for own sends (`?1` is this
/// node), its delivery state and attempt count.
const LINE_SELECT: &str =
    "SELECT h.tag, h.src, h.msg_id, h.text, h.attachment, h.at, o.state, o.attempts, h.meta
     FROM history h
     LEFT JOIN outgoing o ON h.src = ?1 AND o.tag = h.tag AND o.msg_id = h.msg_id";

/// A [`LINE_SELECT`] row as stored, decoded after the query (rusqlite's
/// row errors can't carry ours).
type LineRow = (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    u32,
    Option<String>,
    Option<u32>,
    Option<Vec<u8>>,
);

fn line_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<LineRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
    ))
}

fn line(
    (tag, src, id, text, attachment, at, state, attempts, meta): LineRow,
) -> Result<(GroupTag, Line)> {
    let attachment = attachment
        .as_deref()
        .map(AttachmentDescriptor::decode_body)
        .transpose()?
        .flatten();
    let meta = meta
        .as_deref()
        .map(DeliveryMeta::decode)
        .transpose()?
        .flatten();
    Ok((
        GroupTag(tag.as_slice().try_into()?),
        Line {
            src: NodeId(src.as_slice().try_into()?),
            id: id.as_slice().try_into()?,
            text: String::from_utf8_lossy(&text).into_owned(),
            attachment,
            at,
            delivery: state.as_deref().map(Delivery::parse).transpose()?,
            attempts,
            meta,
            reactions: Vec::new(),
        },
    ))
}

pub(super) fn now_s() -> u32 {
    #[cfg(test)]
    if let Some(now) = tests::NOW_S.get() {
        return now;
    }
    let base = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    base.max(0) as u32
}

/// Deterministic per-`(tag, node)` jittered PCS interval in `[100%, 150%]` of
/// `base_s` (giving a true `>= base_s` floor while spreading rotations across a
/// 20–50 node LoRa mesh).
fn pcs_jittered_interval(tag: GroupTag, me: NodeId, base_s: u32) -> u32 {
    use sha2::{Digest as _, Sha256};
    let spread = base_s / 2;
    if spread == 0 {
        return base_s;
    }
    let mut h = Sha256::new();
    h.update(b"tycus-pcs-interval-v1");
    h.update(tag.0);
    h.update(me.0);
    let digest = h.finalize();
    let raw = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
    let jitter = (raw % (u64::from(spread) + 1)) as u32;
    base_s.saturating_add(jitter)
}

/// Deterministic 1–6 h jittered backoff after an epoch advances without
/// committing this member's pending `UpdateProposal`.
fn pcs_crossed_backoff(tag: GroupTag, me: NodeId, epoch: u64) -> u32 {
    use sha2::{Digest as _, Sha256};
    let span = PCS_CROSSED_BACKOFF_MAX_S - PCS_CROSSED_BACKOFF_MIN_S;
    let mut h = Sha256::new();
    h.update(b"tycus-pcs-crossed-v1");
    h.update(tag.0);
    h.update(me.0);
    h.update(epoch.to_be_bytes());
    let digest = h.finalize();
    let raw = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
    PCS_CROSSED_BACKOFF_MIN_S + (raw % (u64::from(span) + 1)) as u32
}

/// Validate a member's `Update` proposal `LeafNode` on both admin and receiver
/// (spec/mls.md §6): enforces node-id binding, unchanged Ed25519 signature key,
/// empty extensions, valid base capabilities, size cap, and encryption-key
/// uniqueness across all active members (blocking batch poisoning & tree bloat).
fn validate_update_leaf(
    group: &MlsGroup,
    sender_leaf: LeafNodeIndex,
    expected_node: NodeId,
    new_leaf: &LeafNode,
) -> Result<()> {
    GroupType::of_suite(group.ciphersuite())?.check_leaf_size(new_leaf)?;
    ensure!(
        leaf_node_id(new_leaf.credential(), new_leaf.signature_key().as_slice())
            == Some(expected_node),
        "update leaf credential does not match member node id"
    );
    let cur_member = group
        .members()
        .find(|m| m.index == sender_leaf)
        .ok_or_else(|| anyhow!("update sender leaf is not an active member"))?;
    ensure!(
        new_leaf.signature_key().as_slice() == cur_member.signature_key.as_slice(),
        "update leaf changed member signature key"
    );
    ensure!(
        new_leaf.extensions().iter().next().is_none(),
        "update leaf carries unsupported extensions"
    );
    let caps = new_leaf.capabilities();
    ensure!(
        caps.versions().contains(&ProtocolVersion::Mls10)
            && caps.ciphersuites().contains(&group.ciphersuite().into())
            && caps.credentials().contains(&CredentialType::Basic),
        "update leaf capabilities do not support Tycus MLS profile"
    );
    let new_ek_tls = new_leaf.encryption_key().tls_serialize_detached()?;
    for m in group.members() {
        let existing_tls =
            openmls::prelude::tls_codec::VLByteSlice(&m.encryption_key).tls_serialize_detached()?;
        ensure!(
            existing_tls != new_ek_tls,
            "update leaf reuses an active member's encryption key"
        );
    }
    Ok(())
}

/// Remove queued unicast `UpdateProposal` actions for `tag` so offline
/// retries coalesce to one queued send and epoch advances drop dead-epoch
/// proposals before they transmit.
pub(super) fn purge_update_proposal_actions(
    tx: &rusqlite::Connection,
    tag: GroupTag,
) -> Result<()> {
    let rows: Vec<(i64, Vec<u8>)> = {
        let mut st = tx.prepare("SELECT seq, body FROM actions")?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    for (seq, body) in rows {
        if let Ok(Action::SendTo { payload, .. }) = Action::decode(&body)
            && payload.first().copied() == Some(envelope::UPDATE_PROPOSAL)
            && payload.get(1..17) == Some(&tag.0[..])
        {
            tx.execute("DELETE FROM actions WHERE seq = ?1", params![seq])?;
        }
    }
    Ok(())
}

/// Delete any uncommitted self-update HPKE keypairs stored in
/// `openmls_encryption_keys` for `gid` (except `keep_enc_key_tls`, if a commit
/// is about to install that leaf). `MlsGroup::merge_staged_commit` and
/// `MlsGroup::delete` do not prune unchosen `own_leaf_nodes` keypairs.
fn cleanup_uncommitted_own_leaves(
    provider: &Provider<'_>,
    gid: &GroupId,
    keep_enc_key_tls: Option<&[u8]>,
) -> Result<()> {
    let own_leaves: Vec<LeafNode> = provider.storage().own_leaf_nodes(gid)?;
    for leaf in own_leaves {
        let leaf_ek_tls = leaf.encryption_key().tls_serialize_detached()?;
        if keep_enc_key_tls != Some(leaf_ek_tls.as_slice()) {
            provider
                .storage()
                .delete_encryption_key_pair(leaf.encryption_key())?;
        }
    }
    Ok(())
}

/// Run `f` inside a named rollback-only savepoint (unconditionally rolls back
/// and releases the savepoint regardless of whether `f` returns `Ok` or `Err`).
fn run_rollback_savepoint<T>(
    c: &rusqlite::Connection,
    name: &str,
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    c.execute_batch(&format!("SAVEPOINT {name}"))?;
    let res = f();
    c.execute_batch(&format!("ROLLBACK TO {name}; RELEASE {name}"))?;
    res
}

/// Run `f` inside a named savepoint: commits the savepoint on `Ok`, rolls back
/// and releases on `Err`.
fn run_named_savepoint<T>(
    c: &rusqlite::Connection,
    name: &str,
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    c.execute_batch(&format!("SAVEPOINT {name}"))?;
    match f() {
        Ok(v) => {
            c.execute_batch(&format!("RELEASE {name}"))?;
            Ok(v)
        }
        Err(e) => {
            c.execute_batch(&format!("ROLLBACK TO {name}; RELEASE {name}"))?;
            Err(e)
        }
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut b);
    b
}

fn nonzero_secret() -> [u8; 16] {
    loop {
        let s: [u8; 16] = random();
        if s != [0; 16] {
            return s;
        }
    }
}

fn leaf_capabilities(suite: Ciphersuite) -> Capabilities {
    Capabilities::builder().ciphersuites(vec![suite]).build()
}

/// The one lifetime a KeyPackage carries: valid on every clock. Nodes share
/// no clock, and the MLS library checks an added KeyPackage's lifetime
/// against each member's own (spec/mls.md §1, KeyPackage lifetime).
fn key_package_lifetime() -> Lifetime {
    Lifetime::init(0, u64::MAX)
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .padding_size(MLS_PADDING_SIZE)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(OUT_OF_ORDER, 1000))
        .build()
}

fn build_mls_group<I: ChatIdentity>(
    tag: GroupTag,
    group_type: GroupType,
    provider: &Provider<'_>,
    id: &I,
) -> Result<MlsGroup> {
    Ok(MlsGroup::builder()
        .with_group_id(GroupId::from_slice(&tag.0))
        .ciphersuite(group_type.suite())
        .with_capabilities(leaf_capabilities(group_type.suite()))
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .padding_size(MLS_PADDING_SIZE)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(OUT_OF_ORDER, 1000))
        .build(provider, &MlsSigner(id), credential(id))?)
}

/// Upgrade any persisted active OpenMLS groups created by older builds (where
/// `padding_size` defaulted to `0`) to [`MLS_PADDING_SIZE`]. Performs zero
/// writes when all active groups already use [`MLS_PADDING_SIZE`].
fn upgrade_group_padding(conn: &mut rusqlite::Connection) -> Result<()> {
    let tags: Vec<GroupTag> = {
        let mut st = conn.prepare("SELECT tag FROM conversations WHERE closed = 0")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row?;
            if let Ok(arr) = <[u8; 16]>::try_from(raw.as_slice()) {
                out.push(GroupTag(arr));
            }
        }
        out
    };
    let mut needs_upgrade = Vec::new();
    {
        let provider = Provider::new(conn);
        for tag in tags {
            let gid = GroupId::from_slice(&tag.0);
            if let Some(group) = MlsGroup::load(provider.storage(), &gid)?
                && group.configuration().padding_size() != MLS_PADDING_SIZE
            {
                needs_upgrade.push(gid);
            }
        }
    }
    if needs_upgrade.is_empty() {
        return Ok(());
    }
    let cfg = join_config();
    let tx = conn.transaction()?;
    {
        let provider = Provider::new(&tx);
        for gid in needs_upgrade {
            if let Some(mut group) = MlsGroup::load(provider.storage(), &gid)? {
                group.set_configuration(provider.storage(), &cfg)?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

fn oob_tree_context(tag: GroupTag, epoch: u64, tree_hash: &[u8; 32]) -> [u8; 56] {
    let mut ctx = [0u8; 56];
    ctx[..16].copy_from_slice(&tag.0);
    ctx[16..24].copy_from_slice(&epoch.to_be_bytes());
    ctx[24..56].copy_from_slice(tree_hash);
    ctx
}

fn encrypt_oob_tree(
    group: &MlsGroup,
    crypto: &impl openmls_traits::crypto::OpenMlsCrypto,
    tag: GroupTag,
    tree_hash: [u8; 32],
) -> Result<Vec<u8>> {
    let plain = group.export_ratchet_tree().tls_serialize_detached()?;
    let ctx = oob_tree_context(tag, group.epoch().as_u64(), &tree_hash);
    let secret =
        zeroize::Zeroizing::new(group.export_secret(crypto, OOB_TREE_EXPORTER_LABEL, &ctx, 28)?);
    let ct = crypto.aead_encrypt(
        AeadType::Aes128Gcm,
        &secret[..16],
        &plain,
        &secret[16..28],
        &ctx,
    )?;
    Ok(ct)
}

fn decrypt_oob_tree(
    processed: &ProcessedWelcome,
    crypto: &impl openmls_traits::crypto::OpenMlsCrypto,
    tag: GroupTag,
    tree_hash: &[u8; 32],
    ciphertext: &[u8],
) -> Result<RatchetTreeIn> {
    let epoch = processed
        .unverified_group_info()
        .group_context()
        .epoch()
        .as_u64();
    let ctx = oob_tree_context(tag, epoch, tree_hash);
    let secret = zeroize::Zeroizing::new(processed.export_secret(
        crypto,
        OOB_TREE_EXPORTER_LABEL,
        &ctx,
        28,
    )?);
    let plain = crypto.aead_decrypt(
        AeadType::Aes128Gcm,
        &secret[..16],
        ciphertext,
        &secret[16..28],
        &ctx,
    )?;
    Ok(RatchetTreeIn::tls_deserialize_exact(&plain)?)
}

/// Run `f` in a savepoint: its writes (MLS state included) stay only if
/// it succeeds.
fn atomically<T>(c: &rusqlite::Connection, f: impl FnOnce() -> Result<T>) -> Result<T> {
    c.execute_batch("SAVEPOINT step")?;
    match f() {
        Ok(v) => {
            c.execute_batch("RELEASE step")?;
            Ok(v)
        }
        Err(e) => {
            c.execute_batch("ROLLBACK TO step; RELEASE step")?;
            Err(e)
        }
    }
}

fn mls_bytes(m: &MlsMessageOut) -> Result<Vec<u8>> {
    Ok(m.tls_serialize_detached()?)
}

/// Whether the serialized MLS `Welcome` message `welcome_mls` targets only `kp` (N5).
fn welcome_msg_is_for(welcome_mls: &[u8], kp: &KeyPackageRef) -> Result<bool> {
    let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(welcome_mls)?.extract()
    else {
        bail!("not an MLS welcome");
    };
    Ok(w.secrets().len() == 1 && w.secrets()[0].new_member() == *kp)
}

/// The group type and reference of the KeyPackage a stored Knock carries. It
/// is this node's own, so it isn't validated: one an older build made may be
/// past its lifetime.
fn knock_key_package(knock: &[u8]) -> Result<(GroupType, KeyPackageRef)> {
    let Some(Envelope {
        body: Body::Knock { key_package, .. },
        ..
    }) = Envelope::decode(knock)?
    else {
        bail!("stored knock is malformed");
    };
    let MlsMessageBodyIn::KeyPackage(kp) =
        MlsMessageIn::tls_deserialize_exact(&key_package)?.extract()
    else {
        bail!("stored knock does not carry a KeyPackage");
    };
    let kp = kp.tls_serialize_detached()?;
    // `struct { uint16 version; uint16 cipher_suite; … }` (RFC 9420 §10): the
    // library gives a KeyPackage's suite only once it is validated.
    let suite = Ciphersuite::try_from(u16::from_be_bytes([kp[2], kp[3]]))?;
    let crypto = openmls_rust_crypto::RustCrypto::default();
    Ok((
        GroupType::of_suite(suite)?,
        make_key_package_ref(&kp, suite, &crypto)?,
    ))
}

/// Whether the Welcome envelope `env` (as recorded, inline or OOB) was made
/// for the KeyPackage `kp`.
fn welcome_is_for(env: &[u8], kp: &KeyPackageRef) -> Result<bool> {
    let welcome = match Envelope::decode(env)? {
        Some(Envelope {
            body: Body::Welcome { welcome, .. } | Body::WelcomeOob { welcome, .. },
            ..
        }) => welcome,
        _ => bail!("recorded welcome is not a welcome"),
    };
    welcome_msg_is_for(&welcome, kp)
}

/// Returns `true` if `sql` defines a SQLite `CREATE VIRTUAL TABLE`, stripping
/// SQL `--` line comments, `/* ... */` block comments, and arbitrary whitespace
/// so forged `rootpage != 0` virtual tables cannot slip past validation.
#[cfg(feature = "backup")]
fn sql_is_virtual_table(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut cleaned = String::with_capacity(sql.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            cleaned.push(' ');
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            cleaned.push(' ');
        } else {
            let ch = sql[i..].chars().next().unwrap_or(' ');
            cleaned.push(ch);
            i += ch.len_utf8();
        }
    }
    let mut words = cleaned.split_whitespace();
    let w0 = words.next().unwrap_or("");
    let w1 = words.next().unwrap_or("");
    let w2 = words.next().unwrap_or("");
    w0.eq_ignore_ascii_case("CREATE")
        && w1.eq_ignore_ascii_case("VIRTUAL")
        && w2.eq_ignore_ascii_case("TABLE")
}

/// Whether every `CHECK` in table definition `sql` is `CHECK(col = <int>)`
/// or `CHECK(col IN ('word', ...))`, the only forms `chat.db` and the
/// OpenMLS tables use. Anything else could make SQLite evaluate an
/// expression a backup chose on every insert and integrity check. The word
/// is matched anywhere in the text, so a definition that merely mentions
/// it in a string or comment is refused too.
#[cfg(feature = "backup")]
fn sql_checks_are_simple(sql: &str) -> bool {
    let up = sql.to_ascii_uppercase();
    let b = up.as_bytes();
    let mut start = 0;
    while let Some(rel) = up[start..].find("CHECK") {
        let pos = start + rel;
        let end = pos + 5;
        let left_ok = pos == 0 || !(b[pos - 1].is_ascii_alphanumeric() || b[pos - 1] == b'_');
        let right_ok = end == b.len() || !(b[end].is_ascii_alphanumeric() || b[end] == b'_');
        start = end;
        if !(left_ok && right_ok) {
            continue;
        }
        let rest = sql[end..].trim_start();
        let Some(after_open) = rest.strip_prefix('(') else {
            return false;
        };
        let mut depth = 1usize;
        let mut close = None;
        for (i, ch) in after_open.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close_idx) = close else {
            return false;
        };
        let body = after_open[..close_idx].trim();
        let col_end = body
            .bytes()
            .position(|c| !(c.is_ascii_alphanumeric() || c == b'_'))
            .unwrap_or(body.len());
        if col_end == 0 {
            return false;
        }
        let tail = body[col_end..].trim_start();
        let ok = if let Some(rhs) = tail.strip_prefix('=') {
            rhs.trim().parse::<i64>().is_ok()
        } else if tail.get(..2).is_some_and(|w| w.eq_ignore_ascii_case("IN"))
            && tail[2..].starts_with(|c: char| c.is_ascii_whitespace() || c == '(')
        {
            tail[2..]
                .trim()
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
                .is_some_and(|list| {
                    !list.trim().is_empty()
                        && list.split(',').all(|item| {
                            item.trim()
                                .strip_prefix('\'')
                                .and_then(|s| s.strip_suffix('\''))
                                .is_some_and(|v| {
                                    !v.is_empty()
                                        && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                                })
                        })
                })
        } else {
            false
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Serialize an attached or main SQLite schema directly from memory via
/// `sqlite3_serialize`, zeroizing and freeing SQLite's buffer on drop.
#[cfg(feature = "backup")]
pub(crate) fn serialize_db_schema(
    conn: &rusqlite::Connection,
    schema: &std::ffi::CStr,
    max_bytes: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use rusqlite::ffi;
    use zeroize::{Zeroize as _, Zeroizing};

    struct SqliteOwnedBuf {
        ptr: *mut u8,
        len: usize,
    }
    impl Drop for SqliteOwnedBuf {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `ptr` was allocated by `sqlite3_serialize` with `len` valid bytes.
                unsafe {
                    std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
                    ffi::sqlite3_free(self.ptr.cast());
                }
            }
        }
    }

    let mut size: ffi::sqlite3_int64 = 0;
    // SAFETY: `conn.handle()` is a live `sqlite3*` and `schema` is NUL-terminated.
    let ptr = unsafe { ffi::sqlite3_serialize(conn.handle(), schema.as_ptr(), &mut size, 0) };
    ensure!(
        !ptr.is_null() && size > 0,
        "serializing in-memory SQLite database failed"
    );
    let len = usize::try_from(size).context("negative serialized SQLite size")?;
    let guard = SqliteOwnedBuf { ptr, len };
    ensure!(
        len <= max_bytes,
        "serialized chat.db ({len} bytes) exceeds maximum backup size ({max_bytes} bytes)"
    );
    // SAFETY: `guard.ptr` points to `len` initialized bytes live until `guard` drops.
    let bytes = Zeroizing::new(unsafe { std::slice::from_raw_parts(guard.ptr, len) }.to_vec());
    drop(guard);
    Ok(bytes)
}

/// Load a plaintext SQLite 3 image into an in-memory connection via
/// `sqlite3_deserialize` so untrusted backup images never touch disk.
#[cfg(feature = "backup")]
fn deserialize_db_in_memory(bytes: &[u8]) -> Result<rusqlite::Connection> {
    use rusqlite::ffi;

    ensure!(
        bytes.len() >= 16,
        "imported chat.db is shorter than a SQLite header"
    );
    ensure!(
        &bytes[..16] == b"SQLite format 3\0",
        "imported chat.db is not a valid SQLite 3 database"
    );
    let conn = rusqlite::Connection::open_in_memory()?;
    let len_u64 = u64::try_from(bytes.len())?;
    let len_i64 = ffi::sqlite3_int64::try_from(bytes.len())?;
    // SAFETY: allocates `len_u64` bytes with SQLite's allocator.
    let ptr = unsafe { ffi::sqlite3_malloc64(len_u64) } as *mut u8;
    ensure!(
        !ptr.is_null(),
        "sqlite3_malloc64 failed for imported chat.db"
    );
    // SAFETY: `ptr` is non-null and valid for `bytes.len()` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
    }
    // `FREEONCLOSE` hands `ptr` ownership to SQLite on both success and failure.
    let flags = ffi::SQLITE_DESERIALIZE_FREEONCLOSE | ffi::SQLITE_DESERIALIZE_RESIZEABLE;
    // SAFETY: `conn.handle()` is live and `ptr` was allocated by `sqlite3_malloc64`.
    let rc = unsafe {
        ffi::sqlite3_deserialize(
            conn.handle(),
            c"main".as_ptr(),
            ptr,
            len_i64,
            len_i64,
            flags,
        )
    };
    ensure!(rc == ffi::SQLITE_OK, "sqlite3_deserialize failed (rc={rc})");
    Ok(conn)
}

impl<I: ChatIdentity> Chat<I> {
    /// Open `<dir>/chat.db`, holding an exclusive lock for this run: one
    /// writer per data directory, so no two processes advance stale copies
    /// of a group.
    pub fn open(dir: &Path, id: I) -> Result<Self> {
        Self::open_inner(dir, id, None)
    }

    /// Open a SQLCipher-encrypted `<dir>/chat.db` using `K_chat_db`
    /// (spec/vault.md §4.2).
    #[cfg(feature = "at-rest")]
    pub fn open_encrypted(dir: &Path, id: I, db_key: &[u8; 32]) -> Result<Self> {
        Self::open_inner(dir, id, Some(db_key))
    }

    fn open_inner(dir: &Path, id: I, db_key: Option<&[u8; 32]>) -> Result<Self> {
        // Acquire `chat.lock` *before* checking vault markers so first-startup
        // chat open and in-place vault migration serialize with zero TOCTOU
        // window (spec/vault.md §6).
        let lock_path = dir.join("chat.lock");
        let mut lock_opts = std::fs::OpenOptions::new();
        lock_opts
            .read(true)
            .write(true)
            .create(true)
            .truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // A symlink is refused, and a FIFO neither blocks the open
            // nor passes the check below.
            lock_opts
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let lock = lock_opts
            .open(&lock_path)
            .with_context(|| format!("opening {}", lock_path.display()))?;
        ensure!(
            lock.metadata()
                .with_context(|| format!("stat {}", lock_path.display()))?
                .is_file(),
            "chat.lock {} is not a regular file",
            lock_path.display()
        );
        // flock(2) directly: std's `File::lock` is unsupported on Android.
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error()).context("locking chat state");
        }
        if db_key.is_none() {
            ensure!(
                !dir.join("vault.meta").exists() && !dir.join(".vault_migrating").exists(),
                "directory {} has an encrypted local vault; unlock it before opening chat.db",
                dir.display()
            );
        }
        let mut conn = store::open_with_key(&dir.join("chat.db"), db_key)?;
        upgrade_group_padding(&mut conn)?;
        Ok(Self {
            conn,
            id,
            wal_truncated_at: None,
            _lock: lock,
            mailbox_join_retries: BTreeMap::new(),
            #[cfg(all(feature = "backup", feature = "at-rest"))]
            dir: dir.to_path_buf(),
            #[cfg(all(feature = "backup", feature = "at-rest"))]
            encrypted: db_key.is_some(),
            crash_at: None,
            #[cfg(test)]
            inline_welcome_limit: crate::daemon::MAX_UNICAST,
            #[cfg(test)]
            max_tree_chunk: envelope::MAX_TREE_CHUNK,
            #[cfg(test)]
            pcs_interval_s: PCS_INTERVAL_S,
            #[cfg(test)]
            pcs_msg_threshold: PCS_MSG_THRESHOLD,
            #[cfg(test)]
            pcs_admin_min_interval_s: PCS_ADMIN_MIN_INTERVAL_S,
            #[cfg(test)]
            pcs_retry_base_s: PCS_RETRY_BASE_S,
        })
    }

    fn pcs_interval_s(&self) -> u32 {
        #[cfg(test)]
        {
            self.pcs_interval_s
        }
        #[cfg(not(test))]
        {
            PCS_INTERVAL_S
        }
    }

    fn pcs_msg_threshold(&self) -> u32 {
        #[cfg(test)]
        {
            self.pcs_msg_threshold
        }
        #[cfg(not(test))]
        {
            PCS_MSG_THRESHOLD
        }
    }

    fn pcs_admin_min_interval_s(&self) -> u32 {
        #[cfg(test)]
        {
            self.pcs_admin_min_interval_s
        }
        #[cfg(not(test))]
        {
            PCS_ADMIN_MIN_INTERVAL_S
        }
    }

    fn pcs_retry_base_s(&self) -> u32 {
        #[cfg(test)]
        {
            self.pcs_retry_base_s
        }
        #[cfg(not(test))]
        {
            PCS_RETRY_BASE_S
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.id.node_id()
    }

    fn point(&self, name: &'static str) -> Result<()> {
        if self.crash_at == Some(name) {
            bail!("crash injected at {name}");
        }
        failpoint::hit(name);
        Ok(())
    }

    /// Queue `a`, returning its id (its idempotency key).
    fn push(tx: &rusqlite::Connection, a: &Action) -> Result<[u8; 16]> {
        let op: [u8; 16] = random();
        tx.execute(
            "INSERT INTO actions (op_id, body) VALUES (?1, ?2)",
            params![&op[..], a.encode()?],
        )?;
        Ok(op)
    }

    /// Execute outstanding actions in order (at least once each; their
    /// effects are idempotent). An action that fails (no route yet, next
    /// hop full) stays pending with its error and holds back only the later
    /// actions of its own stream (its conversation, or its unicast
    /// destination); the rest proceed. A permanent revocation refusal is
    /// recorded for the admin and releases the stream. Returns how many remain.
    pub fn drain(&mut self, d: &mut impl Daemon) -> Result<usize> {
        let rows: Vec<(i64, Vec<u8>, Vec<u8>)> = {
            let mut st = self
                .conn
                .prepare("SELECT seq, op_id, body FROM actions ORDER BY seq")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut blocked: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut left = 0;
        for (seq, op, body) in rows {
            let idem: [u8; 16] = op.try_into().map_err(|_| anyhow!("bad op id"))?;
            let action = Action::decode(&body)?;
            let stream = action.stream();
            if blocked.contains(&stream) {
                left += 1;
                continue;
            }
            let mut failed_revocation = None;
            let r = match action {
                Action::SendGroup { tag, payload } => d.send_group(tag, payload, idem).map(Some),
                Action::SendTo { dest, payload } => d.send_to(dest, payload, idem).map(Some),
                Action::RefreshMailbox { tag, dest } => {
                    match store::conversation(&self.conn, tag)? {
                        Some(c)
                            if !c.closed
                                && c.admin == self.id.node_id()
                                && c.mailboxes.contains(&dest) =>
                        {
                            store::active_mailbox_version(&self.conn, tag, dest).and_then(|ver| {
                                d.issue_cap(c.nonce, dest, Right::Subscribe, ver)
                                    .and_then(|cap| {
                                        d.send_to(dest, join(tag, &c.roots, &cap)?, idem).map(Some)
                                    })
                            })
                        }
                        // The mailbox or its conversation went away before the retry.
                        _ => Ok(None),
                    }
                }
                Action::Subscribe {
                    tag,
                    roots,
                    cap,
                    mailboxes,
                } => d.subscribe(tag, roots, cap, mailboxes).map(|()| None),
                Action::SetMailboxes { tag, mailboxes } => {
                    d.set_mailboxes(tag, mailboxes).map(|()| None)
                }
                Action::GrantPublish { cap } => d.grant_publish(cap).map(|()| None),
                Action::Unsubscribe { tag } => d.unsubscribe(tag).map(|()| None),
                Action::Revoke {
                    tag,
                    nonce,
                    subject,
                    rights,
                    version,
                } => match d.revoke(tag, nonce, subject, rights, version) {
                    Err(e) if e.is::<mesh_core::node::RevocationLimit>() => {
                        failed_revocation = Some(format!(
                            "Group {} could not revoke {} at version {version} because it reached the revocation limit. Move to a new group.",
                            crate::config::hex(&tag.0),
                            crate::config::hex(&subject.0)
                        ));
                        Ok(None)
                    }
                    result => result.map(|()| None),
                },
            };
            let sent = match r {
                Ok(s) => s,
                Err(e) => {
                    self.conn.execute(
                        "UPDATE actions SET error = ?2 WHERE seq = ?1",
                        params![seq, format!("{e:#}")],
                    )?;
                    blocked.insert(stream);
                    left += 1;
                    continue;
                }
            };
            self.point("chat_action_before_done")?;
            let tx = self.conn.transaction()?;
            if let Some(reason) = failed_revocation {
                // A local action has a 16-byte op id, distinct from an inbound
                // delivery's 8-byte message id in the same diagnostic log.
                store::record_drop(&tx, &self.id.node_id().0, &idem, &reason, now_s())?;
            }
            if let Some(s) = sent {
                // A `Text` attempt: its network id (what a `Stored` names)
                // and its deadline, a duration from now on this app's own
                // clock (spec/app.md §4).
                tx.execute(
                    "UPDATE outgoing SET net_id = ?2, net_seq = ?3, deadline = ?4 WHERE op_id = ?1",
                    params![
                        &idem[..],
                        &s.msg_id.0[..],
                        seq,
                        now_s().saturating_add(s.expires_s)
                    ],
                )?;
                // A live re-home's `Plain::Migrated` left the chat layer:
                // match by its exact `op_id` and arm `unsub_after` only once
                // the daemon accepts the send, so an offline/LoRa node doesn't
                // prematurely purge an unsent `Plain::Migrated`.
                tx.execute(
                    "UPDATE conversations SET migrate_net_id = ?2, unsub_after = ?3
                     WHERE migrate_op_id = ?1",
                    params![
                        &idem[..],
                        &s.msg_id.0[..],
                        now_s().saturating_add(s.expires_s)
                    ],
                )?;
            }
            tx.execute("DELETE FROM actions WHERE seq = ?1", params![seq])?;
            tx.commit()?;
        }
        Ok(left)
    }

    /// Start a conversation with this node as its admin (and tree root),
    /// served by `mailboxes`: each is sent `Join` with a subscribe
    /// capability of its own, and the admin may update the list later via
    /// [`Chat::set_group_mailboxes`] (spec/mls.md §4–§5).
    pub fn create(
        &mut self,
        name: &str,
        mailboxes: Vec<NodeId>,
        d: &mut impl Daemon,
    ) -> Result<GroupTag> {
        self.create_with_avatar(name, GroupAvatar::None, GroupType::Classic, mailboxes, d)
    }

    /// Start a conversation with an optional shared name and avatar, of type
    /// `group_type` for good (spec/mls.md §1, §4–§5).
    pub fn create_with_avatar(
        &mut self,
        name: &str,
        avatar: GroupAvatar,
        group_type: GroupType,
        mailboxes: Vec<NodeId>,
        d: &mut impl Daemon,
    ) -> Result<GroupTag> {
        let name = clean_group_name(name)?;
        avatar.validate()?;
        let me = self.id.node_id();
        crate::app::check_mailboxes(&mailboxes, me)?;
        self.drain(d)?;
        let nonce: u32 = rand::random();
        let tag = GroupTag::derive(&self.id.public(), nonce);
        ensure!(
            store::conversation(&self.conn, tag)?.is_none(),
            "group tag already exists; retry creating the conversation"
        );
        let sub = d.issue_cap(nonce, me, Right::Subscribe, 1)?;
        let publ = d.issue_cap(nonce, me, Right::Publish, 1)?;
        ensure!(
            sub.tag() == tag,
            "daemon key differs from the chat identity"
        );
        let meta_version = if name.is_empty() && avatar.is_none() {
            0
        } else {
            1
        };
        let tx = self.conn.transaction()?;
        let joined_epoch = {
            let provider = Provider::new(&tx);
            build_mls_group(tag, group_type, &provider, &self.id)?
                .epoch()
                .as_u64()
        };
        store::put_conversation(
            &tx,
            &Conversation {
                tag,
                name,
                nonce,
                admin: me,
                roots: vec![me],
                mailboxes: mailboxes.clone(),
                closed: false,
                out_of_sync: false,
                joined_epoch,
                meta_version,
                avatar,
                mailboxes_version: 0,
                replaces_tag: None,
                superseded_by: None,
                rehomed_at: None,
                group_type,
            },
        )?;
        for &mb in &mailboxes {
            store::upsert_active_mailbox(&tx, tag, mb, 1)?;
        }
        Self::push(
            &tx,
            &Action::Subscribe {
                tag,
                roots: vec![me],
                cap: sub,
                mailboxes: mailboxes.clone(),
            },
        )?;
        Self::push(&tx, &Action::GrantPublish { cap: publ })?;
        for &dest in &mailboxes {
            Self::push(&tx, &Action::RefreshMailbox { tag, dest })?;
        }
        tx.commit()?;
        let now = now_s();
        for mb in mailboxes {
            self.reset_mailbox_join_retry(tag, mb, now);
        }
        self.drain(d)?;
        Ok(tag)
    }

    /// Set, change, or clear a conversation's shared name and avatar (admin
    /// only, spec/mls.md §4). Raises `meta_version` and broadcasts
    /// `Plain::GroupMeta` to the group. Returns the cleaned name.
    pub fn set_group_meta(
        &mut self,
        tag: GroupTag,
        name: &str,
        avatar: GroupAvatar,
        d: &mut impl Daemon,
    ) -> Result<String> {
        let clean = clean_group_name(name)?;
        avatar.validate()?;
        self.drain(d)?;
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(
            conv.admin == self.id.node_id(),
            "only the admin can change conversation info"
        );
        ensure!(!conv.closed, "conversation closed");
        let version = conv
            .meta_version
            .checked_add(1)
            .ok_or_else(|| anyhow!("group metadata version counter overflow"))?;
        let tx = self.conn.transaction()?;
        store::set_group_meta(&tx, tag, &clean, &avatar, version)?;
        Self::push_group_meta(&tx, &self.id, tag)?;
        tx.commit()?;
        self.drain(d)?;
        Ok(clean)
    }

    /// Replace a conversation's mailbox list in priority order (admin only,
    /// spec/mls.md §4, spec/mailbox.md §3). Setting the exact same list in the
    /// same order is a no-op.
    pub fn set_group_mailboxes(
        &mut self,
        tag: GroupTag,
        mailboxes: Vec<NodeId>,
        d: &mut impl Daemon,
    ) -> Result<()> {
        let me = self.id.node_id();
        crate::app::check_mailboxes(&mailboxes, me)?;
        self.drain(d)?;
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(
            conv.admin == me,
            "only the admin can change conversation mailboxes"
        );
        ensure!(!conv.closed, "conversation closed");
        if mailboxes == conv.mailboxes {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        let has_others = {
            let provider = Provider::new(&tx);
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
                .ok_or_else(|| anyhow!("no MLS group"))?;
            ensure!(group.is_active(), "MLS group not active");
            for m in group.members() {
                if let Some(node) = leaf_node_id(&m.credential, &m.signature_key) {
                    ensure!(
                        !mailboxes.contains(&node),
                        "an active group member cannot be listed as a mailbox"
                    );
                }
            }
            group.members().count() > 1
        };
        for &mb in &mailboxes {
            ensure!(
                store::member_version(&tx, tag, mb)?.is_none(),
                "an active group member cannot be listed as a mailbox"
            );
        }
        let added: Vec<NodeId> = mailboxes
            .iter()
            .copied()
            .filter(|m| !conv.mailboxes.contains(m))
            .collect();
        let removed: Vec<(NodeId, u32)> = conv
            .mailboxes
            .iter()
            .copied()
            .filter(|m| !mailboxes.contains(m))
            .map(|m| Ok((m, store::active_mailbox_version(&tx, tag, m)?)))
            .collect::<Result<_>>()?;
        // Verify revocation slot headroom before committing so Action::Revoke
        // (now, on JoinRefused, or on future removal/dissolution) cannot wedge
        // stream `g || tag` against mesh-core's 256-subject limit (spec/mailbox.md §3).
        if !removed.is_empty() {
            store::require_revocation_room(&tx, tag, removed.iter().map(|&(mb, _)| mb))?;
        }
        if !added.is_empty() {
            let mut budget_subjects = store::revocation_budget_subjects(&tx, tag)?;
            budget_subjects.extend(&added);
            ensure!(
                budget_subjects.len() <= mesh_core::node::MAX_REVOCATIONS_PER_GROUP,
                "revocation limit reached ({} subjects per group); cannot add new mailbox that could not be revoked",
                mesh_core::node::MAX_REVOCATIONS_PER_GROUP
            );
        }
        let new_version = if has_others {
            conv.mailboxes_version
                .checked_add(1)
                .ok_or_else(|| anyhow!("group mailboxes version counter overflow"))?
        } else {
            conv.mailboxes_version
        };
        for &mb in &added {
            let ver = store::next_mailbox_version(&tx, tag, mb)?;
            store::upsert_active_mailbox(&tx, tag, mb, ver)?;
        }
        for &(mb, _) in &removed {
            store::mark_mailbox_removed(&tx, tag, mb, false)?;
        }
        store::set_group_mailboxes(&tx, tag, &mailboxes, new_version)?;
        store::clear_cached_welcomes(&tx, tag)?;
        // Update the daemon's subscription list *before* sending Join so fast
        // JoinRefused / Stored replies from added mailboxes are not dropped.
        Self::push(
            &tx,
            &Action::SetMailboxes {
                tag,
                mailboxes: mailboxes.clone(),
            },
        )?;
        for &mb in &added {
            Self::push(&tx, &Action::RefreshMailbox { tag, dest: mb })?;
        }
        if has_others {
            Self::push_group_mailboxes(&tx, &self.id, tag)?;
        }
        for &(mb, cap_ver) in &removed {
            Self::push(
                &tx,
                &Action::Revoke {
                    tag,
                    nonce: conv.nonce,
                    subject: mb,
                    rights: vec![Right::Subscribe],
                    version: cap_ver,
                },
            )?;
        }
        tx.commit()?;
        let now = now_s();
        for mb in added {
            self.reset_mailbox_join_retry(tag, mb, now);
        }
        for (mb, _) in removed {
            self.mailbox_join_retries.remove(&(tag, mb));
        }
        self.drain(d)?;
        Ok(())
    }

    /// Explicit admin mailbox sync (spec/mls.md §4, spec/mailbox.md §3):
    /// always queues a `Join` retry for every listed mailbox (at its current
    /// capability version), and when `mailboxes_version > 0` and the group has
    /// other active members, re-broadcasts `Plain::GroupMailboxes` at the
    /// current version without bumping it.
    pub fn refresh_group_mailboxes(&mut self, tag: GroupTag, d: &mut impl Daemon) -> Result<()> {
        self.drain(d)?;
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(
            conv.admin == self.id.node_id(),
            "only the admin can sync conversation mailboxes"
        );
        ensure!(!conv.closed, "conversation closed");
        let tx = self.conn.transaction()?;
        let unconfirmed = store::unconfirmed_mailboxes(&tx, tag, &conv.mailboxes)?;
        for &dest in &conv.mailboxes {
            Action::queue_mailbox_refresh(&tx, tag, dest)?;
        }
        Self::push_group_mailboxes(&tx, &self.id, tag)?;
        tx.commit()?;
        let now = now_s();
        for mb in unconfirmed {
            self.reset_mailbox_join_retry(tag, mb, now);
        }
        self.drain(d)?;
        Ok(())
    }

    /// Clear any full-mailbox refusal notices for `tag` (admin only).
    pub fn dismiss_mailbox_full_notices(&mut self, tag: GroupTag) -> Result<()> {
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(
            conv.admin == self.id.node_id(),
            "only the admin can dismiss mailbox notices"
        );
        let tx = self.conn.transaction()?;
        store::clear_mailbox_full_notices(&tx, tag)?;
        tx.commit()?;
        self.truncate_wal()?;
        Ok(())
    }

    /// A single-use offer into conversation `tag` (admin only).
    pub fn offer(&mut self, tag: GroupTag, ttl_s: u32) -> Result<Offer> {
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(conv.admin == self.id.node_id(), "only the admin can invite");
        ensure!(!conv.closed, "conversation closed");
        ensure!(ttl_s > 0, "offer lifetime must be positive");
        let offer = Offer {
            group_type: conv.group_type,
            admin: conv.admin,
            tag,
            secret: random(),
            expires: now_s().saturating_add(ttl_s),
        };
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO offers (secret, tag, expires) VALUES (?1, ?2, ?3)",
            params![&offer.secret[..], &tag.0[..], offer.expires],
        )?;
        // The operator may only have learned the tag after the first Join.
        // Multiple offers made offline need just one new Join per mailbox.
        for dest in conv.mailboxes {
            Action::queue_mailbox_refresh(&tx, tag, dest)?;
        }
        tx.commit()?;
        Ok(offer)
    }

    /// Ask to join through `offer`: one transaction stores the KeyPackage
    /// (with its private keys) and the Knock carrying it; a retry reuses
    /// that Knock and never makes a second KeyPackage. A different offer
    /// from the same admin, while still waiting, only replaces the
    /// Knock's proof; a crash before the send leaves the new Knock stored
    /// for the next retry.
    pub fn accept(&mut self, offer: &Offer, d: &mut impl Daemon) -> Result<()> {
        self.accept_with_replaces(offer, None, d)
    }

    fn accept_with_replaces(
        &mut self,
        offer: &Offer,
        replaces_tag: Option<GroupTag>,
        d: &mut impl Daemon,
    ) -> Result<()> {
        self.drain(d)?;
        // Only active or non-superseded member conversations can be reopened
        // by accepting a fresh offer.
        if let Some(existing) = store::conversation(&self.conn, offer.tag)? {
            ensure!(
                existing.admin != self.node_id(),
                "cannot join a conversation you administer"
            );
            ensure!(
                existing.superseded_by.is_none(),
                "conversation has already been moved"
            );
            ensure!(
                existing.group_type == offer.group_type,
                "offer for another group type than the conversation's"
            );
        }
        let known: Option<(String, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT state, knock FROM joins WHERE tag = ?1",
                params![&offer.tag.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((_, knock)) = &known {
            ensure!(
                knock_key_package(knock)?.0 == offer.group_type,
                "offer for another group type than the one knocked for"
            );
        }
        match known.as_ref().map(|(state, _)| state.as_str()) {
            // Still waiting for the Welcome: knock again with the same
            // KeyPackage (the earlier Knock may have expired unanswered).
            // A different offer supersedes the stored one, whose own may
            // have expired unread: the Knock carries the new proof.
            Some("pending") | Some("rejoining") => {
                let proof = offer.proof(self.id.node_id());
                let (admin, knock): (Vec<u8>, Vec<u8>) = self.conn.query_row(
                    "SELECT admin, knock FROM joins WHERE tag = ?1",
                    params![&offer.tag.0[..]],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let Some(Envelope {
                    body:
                        Body::Knock {
                            proof: stored,
                            key_package,
                        },
                    ..
                }) = Envelope::decode(&knock)?
                else {
                    bail!("stored knock is not a knock");
                };
                if stored != proof {
                    // Tags aren't secret: an offer naming another admin
                    // could hand the KeyPackage, and the group, to it.
                    ensure!(
                        admin.as_slice() == offer.admin.0,
                        "offer from another admin than the one knocked on"
                    );
                    ensure!(offer.expires >= now_s(), "offer expired");
                    let knock = Envelope {
                        tag: offer.tag,
                        body: Body::Knock { proof, key_package },
                    }
                    .encode()?;
                    self.conn.execute(
                        "UPDATE joins SET knock = ?2, replaces_tag = COALESCE(replaces_tag, ?3)
                         WHERE tag = ?1",
                        params![&offer.tag.0[..], &knock, replaces_tag.map(|t| t.0.to_vec())],
                    )?;
                } else if let Some(old_tag) = replaces_tag {
                    self.conn.execute(
                        "UPDATE joins SET replaces_tag = COALESCE(replaces_tag, ?2) WHERE tag = ?1",
                        params![&offer.tag.0[..], &old_tag.0[..]],
                    )?;
                }
                self.knock_again(offer.tag)?
            }
            Some("joined") | Some("leaving") => {
                // Already joined before (or leaving/closed after removal):
                // re-pasting the same offer is a no-op, while a fresh offer
                // from the same admin re-knocks with a new KeyPackage so a
                // removed or left member (even one whose branch was cut by
                // Revoke before the removal Commit arrived) can be re-added
                // without deleting local history (spec/mls.md §5).
                let proof = offer.proof(self.id.node_id());
                let (admin, knock): (Vec<u8>, Vec<u8>) = self.conn.query_row(
                    "SELECT admin, knock FROM joins WHERE tag = ?1",
                    params![&offer.tag.0[..]],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let Some(Envelope {
                    body: Body::Knock { proof: stored, .. },
                    ..
                }) = Envelope::decode(&knock)?
                else {
                    bail!("stored knock is not a knock");
                };
                if stored != proof {
                    ensure!(
                        admin.as_slice() == offer.admin.0,
                        "offer from another admin than the one knocked on"
                    );
                    ensure!(offer.expires >= now_s(), "offer expired");
                    let tx = self.conn.transaction()?;
                    store::clear_oob_staging(&tx, offer.tag)?;
                    let knock_bytes =
                        Self::knock(&tx, &self.id, offer.tag, proof, offer.group_type)?;
                    tx.execute(
                        "UPDATE joins SET state = 'rejoining', knock = ?2, group_full = 0,
                           replaces_tag = COALESCE(replaces_tag, ?3) WHERE tag = ?1",
                        params![
                            &offer.tag.0[..],
                            &knock_bytes,
                            replaces_tag.map(|t| t.0.to_vec())
                        ],
                    )?;
                    Self::push(
                        &tx,
                        &Action::SendTo {
                            dest: offer.admin,
                            payload: knock_bytes,
                        },
                    )?;
                    tx.commit()?;
                    self.point("chat_accept_after_commit")?;
                }
            }
            Some(_) => {}
            None => {
                ensure!(offer.expires >= now_s(), "offer expired");
                let tx = self.conn.transaction()?;
                let proof = offer.proof(self.id.node_id());
                let knock_bytes = Self::knock(&tx, &self.id, offer.tag, proof, offer.group_type)?;
                tx.execute(
                    "INSERT INTO joins (tag, admin, state, knock, replaces_tag)
                     VALUES (?1, ?2, 'pending', ?3, ?4)",
                    params![
                        &offer.tag.0[..],
                        &offer.admin.0[..],
                        &knock_bytes,
                        replaces_tag.map(|t| t.0.to_vec())
                    ],
                )?;
                Self::push(
                    &tx,
                    &Action::SendTo {
                        dest: offer.admin,
                        payload: knock_bytes,
                    },
                )?;
                tx.commit()?;
                self.point("chat_accept_after_commit")?;
            }
        }
        self.drain(d)?;
        Ok(())
    }

    /// Re-home `old_tag` into a fresh `GroupTag` administered by this node
    /// (spec/mls.md §5, *Re-homing a group*).
    ///
    /// - **Active conversation (`!old.closed`):** creates `new_tag` with the
    ///   copied metadata and `mailboxes` (defaulting to `old.mailboxes`),
    ///   records a 30-day roster-scoped offer covering every other active
    ///   member in `old_tag`'s live MLS tree, and broadcasts `Plain::Migrated`
    ///   inside `old_tag`. `old_tag` stays subscribed in the daemon until
    ///   `Plain::Migrated` is stored or expires so hop-1 custody isn't cut.
    /// - **Restored-admin archived conversation (`old.closed && old.admin == me`):**
    ///   requires an explicit `recipients` slice (confirmed by the caller so a
    ///   stale backup never re-admits a previously removed member), mints one
    ///   per-recipient offer bound to each recipient's `NodeId`, and sends each
    ///   a unicast `Body::MigrateOffer`.
    pub fn rehome_conversation(
        &mut self,
        old_tag: GroupTag,
        mailboxes: Option<Vec<NodeId>>,
        recipients: Option<&[NodeId]>,
        offer_ttl_s: Option<u32>,
        d: &mut impl Daemon,
    ) -> Result<GroupTag> {
        self.rehome_conversation_as(None, old_tag, mailboxes, recipients, offer_ttl_s, d)
    }

    /// [`Chat::rehome_conversation`] into a group of type `group_type`, or
    /// `old_tag`'s own if `None`.
    pub fn rehome_conversation_as(
        &mut self,
        group_type: Option<GroupType>,
        old_tag: GroupTag,
        mailboxes: Option<Vec<NodeId>>,
        recipients: Option<&[NodeId]>,
        offer_ttl_s: Option<u32>,
        d: &mut impl Daemon,
    ) -> Result<GroupTag> {
        self.drain(d)?;
        let old = store::conversation(&self.conn, old_tag)?
            .ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(
            old.superseded_by.is_none(),
            "conversation has already been moved"
        );
        let group_type = group_type.unwrap_or(old.group_type);
        old.group_type.check_move_to(group_type)?;
        let check_fits = |others: usize| {
            ensure!(
                others < group_type.max_members(),
                "a {} group holds at most {} members, and this one would have {}",
                group_type.as_str(),
                group_type.max_members(),
                others + 1
            );
            Ok(())
        };
        let me = self.id.node_id();
        let ttl_s = offer_ttl_s.unwrap_or(DEFAULT_REHOME_OFFER_TTL_S);
        ensure!(ttl_s > 0, "offer lifetime must be positive");
        let explicit_recipients = if old.closed {
            ensure!(
                old.admin == me,
                "only the admin can re-home a closed conversation"
            );
            let list = recipients.ok_or_else(|| {
                anyhow!("re-homing an archived admin conversation requires explicit recipients")
            })?;
            let mut uniq: Vec<NodeId> = list.iter().copied().filter(|&n| n != me).collect();
            uniq.sort();
            uniq.dedup();
            ensure!(
                !uniq.is_empty(),
                "re-homing an archived admin conversation requires at least one recipient other than yourself"
            );
            check_fits(uniq.len())?;
            Some(uniq)
        } else {
            ensure!(
                !old.out_of_sync,
                "cannot re-home an out-of-sync conversation; rejoin first or start a new group"
            );
            ensure!(
                store::join_state(&self.conn, old_tag)?.as_deref() != Some("leaving"),
                "leaving this conversation"
            );
            ensure!(
                recipients.is_none(),
                "live re-home invites the active MLS roster automatically"
            );
            None
        };
        let mailboxes = mailboxes.unwrap_or_else(|| old.mailboxes.clone());
        crate::app::check_mailboxes(&mailboxes, me)?;

        let mut nonce: u32 = rand::random();
        let mut new_tag = GroupTag::derive(&self.id.public(), nonce);
        for _ in 0..8 {
            if new_tag != old_tag && store::conversation(&self.conn, new_tag)?.is_none() {
                break;
            }
            nonce = rand::random();
            new_tag = GroupTag::derive(&self.id.public(), nonce);
        }
        ensure!(
            new_tag != old_tag && store::conversation(&self.conn, new_tag)?.is_none(),
            "group tag collision; retry re-homing the conversation"
        );
        let sub = d.issue_cap(nonce, me, Right::Subscribe, 1)?;
        let publ = d.issue_cap(nonce, me, Right::Publish, 1)?;
        ensure!(
            sub.tag() == new_tag,
            "daemon key differs from the chat identity"
        );
        let joins = mailboxes
            .iter()
            .map(|&mb| {
                let cap = d.issue_cap(nonce, mb, Right::Subscribe, 1)?;
                Ok((mb, join(new_tag, &[me], &cap)?))
            })
            .collect::<Result<Vec<_>>>()?;
        let meta_version = if old.name.is_empty() && old.avatar.is_none() {
            0
        } else {
            1
        };
        let now = now_s();
        let expires = now.saturating_add(ttl_s);

        let tx = self.conn.transaction()?;
        let joined_epoch = {
            let provider = Provider::new(&tx);
            build_mls_group(new_tag, group_type, &provider, &self.id)?
                .epoch()
                .as_u64()
        };
        store::put_conversation(
            &tx,
            &Conversation {
                tag: new_tag,
                name: old.name.clone(),
                nonce,
                admin: me,
                roots: vec![me],
                mailboxes: mailboxes.clone(),
                closed: false,
                out_of_sync: false,
                joined_epoch,
                meta_version,
                avatar: old.avatar.clone(),
                mailboxes_version: 0,
                replaces_tag: Some(old_tag),
                superseded_by: None,
                rehomed_at: Some(now),
                group_type,
            },
        )?;
        for &mb in &mailboxes {
            store::upsert_active_mailbox(&tx, new_tag, mb, 1)?;
        }
        Self::push(
            &tx,
            &Action::Subscribe {
                tag: new_tag,
                roots: vec![me],
                cap: sub,
                mailboxes: mailboxes.clone(),
            },
        )?;
        Self::push(&tx, &Action::GrantPublish { cap: publ })?;
        for (dest, payload) in joins {
            Self::push(&tx, &Action::SendTo { dest, payload })?;
        }

        if let Some(uniq) = explicit_recipients {
            store::set_rehome_reason(&tx, new_tag, MIGRATE_REASON_BACKUP_RESTORE)?;
            // Restored-admin archived group: one per-recipient unicast
            // `MigrateOffer` with a distinct secret bound to that node id.
            for dest in uniq {
                let secret = nonzero_secret();
                tx.execute(
                    "INSERT INTO offers (secret, tag, expires, roster_scoped) VALUES (?1, ?2, ?3, 1)",
                    params![&secret[..], &new_tag.0[..], expires],
                )?;
                store::put_offer_roster(&tx, &secret, &[dest])?;
                let payload = Envelope {
                    tag: old_tag,
                    body: Body::MigrateOffer {
                        new_tag,
                        secret,
                        reason: MIGRATE_REASON_BACKUP_RESTORE,
                        group_type,
                    },
                }
                .encode()?;
                Self::push(&tx, &Action::SendTo { dest, payload })?;
            }
            Self::purge_migrate_offer_actions(&tx, None, Some(old_tag), None)?;
            Self::supersede_old_tag(&tx, old_tag, new_tag)?;
        } else {
            let live_reason = if old.admin == me {
                MIGRATE_REASON_ADMIN_HANDOFF
            } else {
                MIGRATE_REASON_ADMIN_LOST
            };
            store::set_rehome_reason(&tx, new_tag, live_reason)?;
            // Active group: collect active non-self roster from `old_tag`'s
            // live MLS tree and publish one E2EE `Plain::Migrated` inside it.
            let (roster, secret, payload) = {
                let provider = Provider::new(&tx);
                let mut old_group =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_tag.0))?
                        .ok_or_else(|| anyhow!("no MLS group"))?;
                ensure!(old_group.is_active(), "conversation is not active");
                let mut roster: Vec<NodeId> = old_group
                    .members()
                    .filter_map(|m| leaf_node_id(&m.credential, &m.signature_key))
                    .filter(|&n| n != me)
                    .collect();
                roster.sort();
                roster.dedup();
                check_fits(roster.len())?;
                if roster.is_empty() {
                    (roster, [0u8; 16], None)
                } else {
                    let secret = nonzero_secret();
                    let plain = Plain::Migrated {
                        id: random(),
                        new_tag,
                        new_admin: me,
                        secret,
                        reason: live_reason,
                        group_type,
                    };
                    let msg = mls_bytes(&old_group.create_message(
                        &provider,
                        &MlsSigner(&self.id),
                        &plain.encode(),
                    )?)?;
                    let payload = Envelope {
                        tag: old_tag,
                        body: Body::App { msg },
                    }
                    .encode()?;
                    (roster, secret, Some(payload))
                }
            };
            // Drop `old_tag`'s MLS secrets immediately once `Plain::Migrated`
            // has been encrypted (spec/mls.md §6 forward-secrecy hygiene).
            Self::delete_mls_group(&tx, old_tag)?;
            Self::purge_group_actions(&tx, old_tag)?;
            Self::purge_migrate_offer_actions(&tx, None, Some(old_tag), None)?;
            Self::supersede_old_tag(&tx, old_tag, new_tag)?;
            if let Some(payload) = payload {
                tx.execute(
                    "INSERT INTO offers (secret, tag, expires, roster_scoped) VALUES (?1, ?2, ?3, 1)",
                    params![&secret[..], &new_tag.0[..], expires],
                )?;
                store::put_offer_roster(&tx, &secret, &roster)?;
                let op_id = Self::push(
                    &tx,
                    &Action::SendGroup {
                        tag: old_tag,
                        payload,
                    },
                )?;
                // Keep `old_tag` subscribed in the daemon until `Plain::Migrated`
                // has been accepted by the daemon (`drain` arms `unsub_after`
                // using `migrate_op_id`) and is either stored or expires.
                tx.execute(
                    "UPDATE conversations
                     SET unsub_after = NULL, migrate_net_id = NULL, migrate_op_id = ?2
                     WHERE tag = ?1",
                    params![&old_tag.0[..], &op_id[..]],
                )?;
            } else {
                // Solo group: nobody to notify, unsubscribe `old_tag` at once.
                Self::push(&tx, &Action::Unsubscribe { tag: old_tag })?;
            }
        }
        tx.commit()?;
        self.mailbox_join_retries.retain(|(t, _), _| *t != old_tag);
        for mb in mailboxes {
            self.reset_mailbox_join_retry(new_tag, mb, now);
        }
        self.drain(d)?;
        Ok(new_tag)
    }

    /// Accept a received migration notice `(old_tag, new_tag)`: sends a normal
    /// `Knock` for `new_tag` while keeping `old_tag` active until `new_tag`'s
    /// `Welcome` arrives (spec/mls.md §5).
    pub fn accept_migration(
        &mut self,
        old_tag: GroupTag,
        new_tag: GroupTag,
        d: &mut impl Daemon,
    ) -> Result<()> {
        self.drain(d)?;
        let old = store::conversation(&self.conn, old_tag)?
            .ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(
            old.admin != self.id.node_id() || old.closed,
            "cannot accept a migration for an active group you administer"
        );
        ensure!(
            old.superseded_by.is_none(),
            "conversation has already been moved"
        );
        ensure!(
            store::conversation(&self.conn, new_tag)?.is_none(),
            "already in destination conversation"
        );
        let notice = store::migration(&self.conn, old_tag, new_tag)?
            .ok_or_else(|| anyhow!("no such migration notice"))?;
        ensure!(
            notice.new_admin != self.id.node_id(),
            "cannot join a conversation you administer"
        );
        if notice.reason == MIGRATE_REASON_ADMIN_LOST && !old.closed {
            let provider = Provider::new(&self.conn);
            let old_group =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_tag.0))?
                    .ok_or_else(|| anyhow!("no active MLS group for admin-lost migration"))?;
            ensure!(
                old_group.is_active()
                    && old_group.members().any(|m| {
                        leaf_node_id(&m.credential, &m.signature_key) == Some(notice.from_node)
                    }),
                "admin-lost migration sender is no longer in the group roster"
            );
        }
        // Only the admin enforces offer expiry; use a local future value so
        // `accept_with_replaces` sends the Knock and lets the admin judge it.
        let offer = Offer {
            group_type: notice.group_type,
            admin: notice.new_admin,
            tag: notice.new_tag,
            secret: notice.secret,
            expires: now_s().saturating_add(60),
        };
        self.accept_with_replaces(&offer, Some(old_tag), d)
    }

    /// Dismiss a received migration notice locally so it no longer surfaces.
    /// Also cancels any still-waiting join started from this notice and purges
    /// its unsent `Knock` and staged OOB chunks so a late `Welcome` cannot
    /// supersede `old_tag`.
    pub fn dismiss_migration(&mut self, old_tag: GroupTag, new_tag: GroupTag) -> Result<bool> {
        let tx = self.conn.transaction()?;
        let changed = store::dismiss_migration(&tx, old_tag, new_tag)?;
        let cancelled: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM joins
             WHERE tag = ?1 AND replaces_tag = ?2 AND state = 'pending')",
            params![&new_tag.0[..], &old_tag.0[..]],
            |r| r.get(0),
        )?;
        if cancelled {
            Self::drop_waiting_join(&tx, new_tag)?;
        }
        tx.commit()?;
        Ok(changed || cancelled)
    }

    /// Forget a join still waiting for its first Welcome, with its unsent
    /// `Knock` and staged OOB chunks, so a late `Welcome` is refused.
    fn drop_waiting_join(tx: &rusqlite::Connection, tag: GroupTag) -> Result<()> {
        Self::delete_join(tx, tag)?;
        Self::purge_bootstrap_actions(tx, tag, None, true)?;
        store::clear_oob_staging(tx, tag)
    }

    /// Re-send unicast `Body::MigrateOffer` notices for re-homed conversation
    /// `new_tag` to every old-roster member in `offer_roster` who has not yet
    /// moved over (and is neither already in `new_tag` nor removed from it).
    /// Returns the number of recipients queued.
    pub fn resend_migration_offers(
        &mut self,
        new_tag: GroupTag,
        d: &mut impl Daemon,
    ) -> Result<usize> {
        self.drain(d)?;
        let me = self.id.node_id();
        let now = now_s();
        let new_conv = store::conversation(&self.conn, new_tag)?
            .ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(
            new_conv.admin == me,
            "only the admin can resend move notices"
        );
        ensure!(!new_conv.closed, "conversation closed");
        ensure!(
            new_conv.superseded_by.is_none(),
            "conversation has already been moved"
        );
        let old_tag = new_conv
            .replaces_tag
            .ok_or_else(|| anyhow!("conversation is not a re-homed group"))?;
        let old_conv = store::conversation(&self.conn, old_tag)?
            .ok_or_else(|| anyhow!("replaced conversation not found"))?;
        let reason = store::rehome_reason(&self.conn, new_tag)?.unwrap_or_else(|| {
            if old_conv.admin == me {
                MIGRATE_REASON_ADMIN_HANDOFF
            } else {
                MIGRATE_REASON_ADMIN_LOST
            }
        });

        let tx = self.conn.transaction()?;
        let active_members: BTreeSet<NodeId> = {
            let provider = Provider::new(&tx);
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&new_tag.0))?
                .ok_or_else(|| anyhow!("no MLS group"))?;
            ensure!(group.is_active(), "conversation is not active");
            group
                .members()
                .filter_map(|m| leaf_node_id(&m.credential, &m.signature_key))
                .collect()
        };
        let removed_members: BTreeSet<NodeId> = {
            let mut st = tx.prepare("SELECT node FROM members WHERE tag = ?1 AND removed = 1")?;
            let rows: Vec<Vec<u8>> = st
                .query_map(params![&new_tag.0[..]], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            rows.into_iter()
                .map(|b| Ok(NodeId(b.as_slice().try_into()?)))
                .collect::<Result<_>>()?
        };

        // Purge any stale queued MigrateOffers for (old_tag -> new_tag) once
        // before re-queuing (avoids O(N^2) scans and drops offers for expired,
        // joined, or removed recipients).
        Self::purge_migrate_offer_actions(&tx, Some(old_tag), Some(new_tag), None)?;

        let refreshed_expires = now.saturating_add(DEFAULT_REHOME_OFFER_TTL_S);
        let pending = store::pending_rehome_offers(&tx, new_tag, now)?;
        let mut sent = 0usize;
        for (dest, secret) in pending {
            if dest == me || active_members.contains(&dest) || removed_members.contains(&dest) {
                store::mark_member_offer_roster_used(&tx, new_tag, dest)?;
                continue;
            }
            tx.execute(
                "UPDATE offers SET expires = MAX(expires, ?2) WHERE secret = ?1",
                params![&secret[..], refreshed_expires],
            )?;
            let payload = Envelope {
                tag: old_tag,
                body: Body::MigrateOffer {
                    new_tag,
                    secret,
                    reason,
                    group_type: new_conv.group_type,
                },
            }
            .encode()?;
            Self::push(&tx, &Action::SendTo { dest, payload })?;
            sent += 1;
        }
        tx.commit()?;
        if sent > 0 {
            self.drain(d)?;
        }
        Ok(sent)
    }

    /// A Knock carrying a fresh KeyPackage for a `group_type` group, whose
    /// private keys are stored in `tx` with it.
    fn knock(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        proof: [u8; 32],
        group_type: GroupType,
    ) -> Result<Vec<u8>> {
        let suite = group_type.suite();
        let provider = Provider::new(tx);
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(leaf_capabilities(suite))
            .key_package_lifetime(key_package_lifetime())
            .build(suite, &provider, &MlsSigner(id), credential(id))?;
        Envelope {
            tag,
            body: Body::Knock {
                proof,
                key_package: MlsMessageOut::from(bundle.key_package().clone())
                    .tls_serialize_detached()?,
            },
        }
        .encode()
    }

    /// Send the stored Knock for `tag` again, unchanged.
    fn knock_again(&mut self, tag: GroupTag) -> Result<()> {
        let (admin, knock): (Vec<u8>, Vec<u8>) = self.conn.query_row(
            "SELECT admin, knock FROM joins WHERE tag = ?1",
            params![&tag.0[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE joins SET group_full = 0 WHERE tag = ?1",
            params![&tag.0[..]],
        )?;
        Self::push(
            &tx,
            &Action::SendTo {
                dest: NodeId(admin.as_slice().try_into()?),
                payload: knock,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Store a Knock with a fresh KeyPackage for `tag`, in place of the
    /// joined one `knock`, and wait for its Welcome (state `rejoining`).
    /// The proof covers the offer, the joiner and the tag, not the
    /// KeyPackage: the first Knock's serves again. Returns the new Knock.
    fn start_rejoin(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        knock: &[u8],
    ) -> Result<Vec<u8>> {
        let Some(Envelope {
            body: Body::Knock { proof, .. },
            ..
        }) = Envelope::decode(knock)?
        else {
            bail!("stored knock is not a knock");
        };
        store::clear_oob_staging(tx, tag)?;
        let (group_type, _) = knock_key_package(knock)?;
        let knock = Self::knock(tx, id, tag, proof, group_type)?;
        tx.execute(
            "UPDATE joins SET state = 'rejoining', knock = ?2, group_full = 0 WHERE tag = ?1",
            params![&tag.0[..], &knock],
        )?;
        Ok(knock)
    }

    /// Knock again on a conversation this node joined, with a fresh
    /// KeyPackage (spec/mls.md §5, "Knocking again"): the cure for a
    /// missed commit. The Welcome that answers replaces the local group.
    /// Repeated while still waiting, it re-sends the same Knock.
    pub fn rejoin(&mut self, tag: GroupTag, d: &mut impl Daemon) -> Result<()> {
        self.drain(d)?;
        ensure!(
            store::conversation(&self.conn, tag)?.is_none_or(|c| c.superseded_by.is_none()),
            "conversation has already been moved"
        );
        let (state, knock): (String, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT state, knock FROM joins WHERE tag = ?1",
                params![&tag.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| anyhow!("not joined through an offer"))?;
        ensure!(state != "leaving", "leaving this conversation");
        if state == "joined" {
            // Even a closed conversation: a removal commit may only have
            // replaced a leaf this node joined late. The admin decides; it
            // refuses a member it removed.
            let tx = self.conn.transaction()?;
            Self::start_rejoin(&tx, &self.id, tag, &knock)?;
            tx.commit()?;
        }
        self.knock_again(tag)?;
        self.drain(d)?;
        Ok(())
    }

    /// Leave conversation `tag` (spec/mls.md §6): propose the removal of
    /// this node's own leaf, for the admin to commit. The conversation is
    /// *leaving* until the commit removing it arrives: no sending, and a
    /// new proposal after each commit that doesn't remove it. Repeated
    /// while leaving, it closes and unsubscribes at once: the admin's
    /// revocation can cut this node's branch before the removal commit
    /// reaches it.
    pub fn leave(&mut self, tag: GroupTag, d: &mut impl Daemon) -> Result<()> {
        self.drain(d)?;
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(!conv.closed, "conversation closed");
        ensure!(
            conv.admin != self.id.node_id(),
            "the admin can't leave its own conversation"
        );
        let state = store::join_state(&self.conn, tag)?;
        ensure!(
            matches!(state.as_deref(), Some("joined" | "leaving")),
            "not a joined member (state {state:?})"
        );
        let tx = self.conn.transaction()?;
        if state.as_deref() == Some("leaving") {
            // Closed for good, as on a removal: no MLS secrets of it stay
            // on disk.
            Self::delete_mls_group(&tx, tag)?;
            tx.execute(
                "UPDATE conversations SET closed = 1 WHERE tag = ?1",
                params![&tag.0[..]],
            )?;
            store::clear_oob_staging(&tx, tag)?;
            store::clear_pcs_pending(&tx, tag, None)?;
            store::clear_pending_updates(&tx, tag)?;
            Self::purge_bootstrap_actions(&tx, tag, None, true)?;
            Self::push(&tx, &Action::Unsubscribe { tag })?;
        } else {
            Self::propose_leaving(&tx, &self.id, tag)?;
            tx.execute(
                "UPDATE joins SET state = 'leaving' WHERE tag = ?1",
                params![&tag.0[..]],
            )?;
        }
        tx.commit()?;
        self.drain(d)?;
        Ok(())
    }

    /// Delete conversation `tag` (spec/mls.md §6):
    /// - **Admin (dissolving):** commits a single MLS `Commit` removing every
    ///   remaining active member, revokes `Subscribe` and `Publish` for every
    ///   active member, revokes `Subscribe` (at each mailbox's current
    ///   capability version) for every listed mailbox so it drops the group
    ///   and its log (spec/mailbox.md §3), unsubscribes, deletes MLS state,
    ///   and removes all local state/history.
    /// - **Non-admin:** if still active (not closed and not already leaving),
    ///   sends a best-effort self-removal `Proposal`, then closes MLS state,
    ///   unsubscribes, and removes all local state/history.
    /// - **Still waiting to join:** drops the request (spec/mls.md §5).
    pub fn delete_conversation(&mut self, tag: GroupTag, d: &mut impl Daemon) -> Result<()> {
        let Some(conv) = store::conversation(&self.conn, tag)? else {
            ensure!(
                store::join_state(&self.conn, tag)?.as_deref() == Some("pending"),
                "no such conversation"
            );
            let tx = self.conn.transaction()?;
            Self::drop_waiting_join(&tx, tag)?;
            tx.commit()?;
            return Ok(());
        };
        let me = self.id.node_id();
        let gid = GroupId::from_slice(&tag.0);
        let tx = self.conn.transaction()?;
        Self::purge_group_actions(&tx, tag)?;
        if conv.admin == me && !conv.closed {
            let provider = Provider::new(&tx);
            if let Some(mut group) = MlsGroup::load(provider.storage(), &gid)? {
                if group.is_active() {
                    let others: Vec<_> = group
                        .members()
                        .filter(|m| leaf_node_id(&m.credential, &m.signature_key) != Some(me))
                        .map(|m| m.index)
                        .collect();
                    if !others.is_empty() {
                        let (commit, _welcome, _gi) =
                            group.remove_members(&provider, &MlsSigner(&self.id), &others)?;
                        let commit_env = Envelope {
                            tag,
                            body: Body::Commit {
                                msg: mls_bytes(&commit)?,
                            },
                        }
                        .encode()?;
                        ensure!(
                            commit_env.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
                            "dissolve commit exceeds {} bytes ({} B)",
                            crate::daemon::MAX_GROUP_PAYLOAD,
                            commit_env.len()
                        );
                        group.merge_pending_commit(&provider)?;
                        Self::push(
                            &tx,
                            &Action::SendGroup {
                                tag,
                                payload: commit_env,
                            },
                        )?;
                    }
                }
                let epoch = group.epoch();
                let own_leaf = group.own_leaf_index().u32();
                cleanup_uncommitted_own_leaves(&provider, &gid, None)?;
                group.delete(provider.storage())?;
                provider
                    .storage()
                    .delete_encryption_epoch_key_pairs(&gid, &epoch, own_leaf)?;
            }
            let active_members: Vec<(NodeId, u32)> = {
                let mut st = tx.prepare(
                    "SELECT node, version FROM members WHERE tag = ?1 AND removed = 0
                     ORDER BY node",
                )?;
                let rows: Vec<(Vec<u8>, u32)> = st
                    .query_map(params![&tag.0[..]], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                rows.into_iter()
                    .map(|(n, v)| Ok((NodeId(n.as_slice().try_into()?), v)))
                    .collect::<Result<_>>()?
            };
            for (node, version) in active_members {
                Self::push(
                    &tx,
                    &Action::Revoke {
                        tag,
                        nonce: conv.nonce,
                        subject: node,
                        rights: vec![Right::Subscribe, Right::Publish],
                        version,
                    },
                )?;
            }
            for &mb in &conv.mailboxes {
                Self::push(
                    &tx,
                    &Action::Revoke {
                        tag,
                        nonce: conv.nonce,
                        subject: mb,
                        rights: vec![Right::Subscribe],
                        version: store::active_mailbox_version(&tx, tag, mb)?,
                    },
                )?;
            }
        } else if conv.admin != me {
            let state = store::join_state(&tx, tag)?;
            if !conv.closed && state.as_deref() != Some("leaving") {
                let active = {
                    let provider = Provider::new(&tx);
                    MlsGroup::load(provider.storage(), &gid)?.is_some_and(|g| g.is_active())
                };
                if active {
                    Self::propose_leaving(&tx, &self.id, tag)?;
                }
            }
            let provider = Provider::new(&tx);
            if let Some(mut group) = MlsGroup::load(provider.storage(), &gid)? {
                let epoch = group.epoch();
                let own_leaf = group.own_leaf_index().u32();
                cleanup_uncommitted_own_leaves(&provider, &gid, None)?;
                group.delete(provider.storage())?;
                provider
                    .storage()
                    .delete_encryption_epoch_key_pairs(&gid, &epoch, own_leaf)?;
            }
        }
        if conv.admin != me || !conv.closed || store::has_pending_unsub(&tx, tag)? {
            Self::delete_mls_group(&tx, tag)?;
            Self::push(&tx, &Action::Unsubscribe { tag })?;
        }
        let ancestors = store::tag_chain(&tx, tag)?;
        let deleted_tags: Vec<GroupTag> = std::iter::once(tag)
            .chain(
                ancestors
                    .into_iter()
                    .map(|c| c.tag)
                    .filter(|&anc| anc != tag),
            )
            .collect();
        for &t in &deleted_tags {
            if t != tag {
                Self::purge_group_actions(&tx, t)?;
                if store::has_pending_unsub(&tx, t)? {
                    Self::delete_mls_group(&tx, t)?;
                    Self::push(&tx, &Action::Unsubscribe { tag: t })?;
                }
            }
            Self::purge_migrate_offer_actions(&tx, Some(t), None, None)?;
            Self::purge_migrate_offer_actions(&tx, None, Some(t), None)?;
            // Clear any child conversation or pending join pointing at `t` so
            // directly deleting a superseded ancestor leaves no dangling link.
            tx.execute(
                "UPDATE conversations SET replaces_tag = NULL, rehomed_at = NULL
                 WHERE replaces_tag = ?1",
                params![&t.0[..]],
            )?;
            tx.execute(
                "UPDATE joins SET replaces_tag = NULL WHERE replaces_tag = ?1",
                params![&t.0[..]],
            )?;
            tx.execute(
                "DELETE FROM offer_roster WHERE secret IN (SELECT secret FROM offers WHERE tag = ?1)",
                params![&t.0[..]],
            )?;
            tx.execute(
                "DELETE FROM migrations WHERE old_tag = ?1 OR new_tag = ?1",
                params![&t.0[..]],
            )?;
            Self::delete_join(&tx, t)?;
            for table in [
                "conversations",
                "group_mailboxes",
                "members",
                "history",
                "deleted_messages",
                "reactions",
                "pending",
                "offers",
                "outgoing",
                "welcome_staging",
                "tree_chunks",
                "pending_updates",
            ] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE tag = ?1"),
                    params![&t.0[..]],
                )?;
            }
        }
        tx.commit()?;
        self.mailbox_join_retries
            .retain(|(t, _), _| !deleted_tags.contains(t));
        self.drain(d)?;
        Ok(())
    }

    /// Remove queued unicast bootstrap actions (`Welcome`, `WelcomeOob`,
    /// `TreeChunk`, and optionally `Knock`) for `tag`, optionally scoped to a
    /// single recipient `dest`.
    fn purge_bootstrap_actions(
        tx: &rusqlite::Connection,
        tag: GroupTag,
        dest_filter: Option<NodeId>,
        include_knock: bool,
    ) -> Result<()> {
        let rows: Vec<(i64, Vec<u8>)> = {
            let mut st = tx.prepare("SELECT seq, body FROM actions")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        for (seq, body) in rows {
            if let Ok(Action::SendTo { dest, payload }) = Action::decode(&body)
                && dest_filter.is_none_or(|d| d == dest)
                && payload.get(1..17) == Some(&tag.0[..])
                && match payload.first().copied() {
                    Some(envelope::WELCOME | envelope::WELCOME_OOB | envelope::TREE_CHUNK) => true,
                    Some(envelope::KNOCK | envelope::UPDATE_PROPOSAL) => include_knock,
                    _ => false,
                }
            {
                tx.execute("DELETE FROM actions WHERE seq = ?1", params![seq])?;
            }
        }
        Ok(())
    }

    /// Remove queued unicast `UpdateProposal` actions for `tag`.
    fn purge_update_proposal_actions(tx: &rusqlite::Connection, tag: GroupTag) -> Result<()> {
        purge_update_proposal_actions(tx, tag)
    }

    /// Remove queued unicast `MigrateOffer` actions matching optional
    /// `old_tag`, `new_tag`, and `dest_filter`.
    fn purge_migrate_offer_actions(
        tx: &rusqlite::Connection,
        old_tag: Option<GroupTag>,
        new_tag: Option<GroupTag>,
        dest_filter: Option<NodeId>,
    ) -> Result<()> {
        let rows: Vec<(i64, Vec<u8>)> = {
            let mut st = tx.prepare("SELECT seq, body FROM actions")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        for (seq, body) in rows {
            if let Ok(Action::SendTo { dest, payload }) = Action::decode(&body)
                && payload.first().copied() == Some(envelope::MIGRATE_OFFER)
                && dest_filter.is_none_or(|d| d == dest)
                && old_tag.is_none_or(|t| payload.get(1..17) == Some(&t.0[..]))
                && new_tag.is_none_or(|t| payload.get(18..34) == Some(&t.0[..]))
            {
                tx.execute("DELETE FROM actions WHERE seq = ?1", params![seq])?;
            }
        }
        Ok(())
    }

    /// Remove stale queued `SendGroup`, `Subscribe`, `GrantPublish`,
    /// `SetMailboxes`, `Unsubscribe`, `RefreshMailbox`, and bootstrap `SendTo`
    /// actions for `tag` before queuing deletion cleanup actions, so a held
    /// pre-delete action cannot block the cleanup stream. Keeps any
    /// already-queued `Revoke`.
    fn purge_group_actions(tx: &rusqlite::Connection, tag: GroupTag) -> Result<()> {
        let mut st = tx.prepare("SELECT seq, body FROM actions")?;
        let rows: Vec<(i64, Vec<u8>)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        drop(st);
        for (seq, body) in rows {
            let drop_it = match Action::decode(&body)? {
                Action::SendGroup { tag: t, .. }
                | Action::Subscribe { tag: t, .. }
                | Action::SetMailboxes { tag: t, .. }
                | Action::Unsubscribe { tag: t }
                | Action::RefreshMailbox { tag: t, .. } => t == tag,
                Action::GrantPublish { cap } => cap.tag() == tag,
                _ => false,
            };
            if drop_it {
                tx.execute("DELETE FROM actions WHERE seq = ?1", params![seq])?;
            }
        }
        Self::purge_bootstrap_actions(tx, tag, None, true)?;
        Ok(())
    }

    /// Publish a Remove proposal for this node's own leaf, in the group's
    /// current epoch. Preserves any already-pending `Update` proposal so an
    /// in-flight `CommitBundle` from the admin still merges cleanly while
    /// leaving (spec/mls.md §6).
    fn propose_leaving(tx: &rusqlite::Connection, id: &I, tag: GroupTag) -> Result<()> {
        let msg = {
            let provider = Provider::new(tx);
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
                .ok_or_else(|| anyhow!("no MLS group"))?;
            let msg = group.leave_group(&provider, &MlsSigner(id))?;
            // The Remove proposal is the admin's to commit inline; drop our
            // local Remove proposal from OpenMLS's proposal store (our pending
            // self-Update, if any, lives in `conversations.pcs_pending_queued`
            // and stays alive for an in-flight CommitBundle).
            let remove_refs: Vec<_> = group
                .pending_proposals()
                .filter(|p| matches!(p.proposal(), Proposal::Remove(_)))
                .map(|p| p.proposal_reference_ref().clone())
                .collect();
            for proposal_ref in &remove_refs {
                group.remove_pending_proposal(provider.storage(), proposal_ref)?;
            }
            mls_bytes(&msg)?
        };
        Self::push(
            tx,
            &Action::SendGroup {
                tag,
                payload: Envelope {
                    tag,
                    body: Body::Proposal { msg },
                }
                .encode()?,
            },
        )?;
        Ok(())
    }

    /// A crash may have happened on either side of the daemon's durable ACK.
    /// ACK is idempotent, so finish that handoff before starting a new one.
    fn resume_pending_ack(&mut self, d: &mut impl Daemon) -> Result<bool> {
        let receipt = self
            .conn
            .query_row(
                "SELECT src, msg_id FROM pending_ack WHERE slot = 1",
                [],
                |row| Ok((NodeId(row.get(0)?), MsgId(row.get(1)?))),
            )
            .optional()?;
        if let Some((src, id)) = receipt {
            d.ack(src, id)?;
            self.conn
                .execute("DELETE FROM pending_ack WHERE slot = 1", [])?;
        }
        Ok(receipt.is_some())
    }

    /// Process every pending delivery from the daemon.
    pub fn sync(&mut self, d: &mut impl Daemon) -> Result<SyncStats> {
        self.drain(d)?;
        let mut stats = SyncStats::default();
        if self.resume_pending_ack(d)? {
            stats.duplicates += 1;
        }
        self.purge_pending()?;
        // Conversations where joining or an add/rejoin commit asks this member
        // to send its `Name` once at the end of the pass (spec/mls.md §4).
        let mut announce_name: BTreeSet<GroupTag> = BTreeSet::new();
        // Conversations where this admin added or replaced a member and should
        // send its current `GroupMeta` once at the end of the pass (spec/mls.md §4).
        let mut announce_meta: BTreeSet<GroupTag> = BTreeSet::new();
        // Conversations where this admin added or replaced a member and should
        // send its current `GroupMailboxes` once at the end of the pass (spec/mls.md §4).
        let mut announce_mailboxes: BTreeSet<GroupTag> = BTreeSet::new();
        while let Some(del) = d.next()? {
            let dup: bool = self.conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM processed WHERE src = ?1 AND msg_id = ?2)
                     OR EXISTS (SELECT 1 FROM dropped WHERE src = ?1 AND msg_id = ?2)",
                params![&del.src.0[..], &del.msg_id.0[..]],
                |row| row.get(0),
            )?;
            let mut pending_ack = false;
            if dup {
                stats.duplicates += 1;
            } else {
                // Admin: capabilities for a new member are issued before
                // the transaction (deterministic, so a redo gets the same).
                let caps = self.caps_for_knock(&del, d)?;
                let admin_min_interval_s = self.pcs_admin_min_interval_s();
                let tx = self.conn.transaction()?;
                let mut step_announce = BTreeSet::new();
                let mut step_announce_meta = BTreeSet::new();
                let mut step_announce_mailboxes = BTreeSet::new();
                let mut step_sent_mailboxes = BTreeSet::new();
                // All or nothing per message: MLS may have advanced a ratchet
                // before a later check failed, and that must not stick.
                let before = tx.total_changes();
                #[cfg(test)]
                let (inline_limit, chunk_size) = (self.inline_welcome_limit, self.max_tree_chunk);
                #[cfg(not(test))]
                let (inline_limit, chunk_size) =
                    (crate::daemon::MAX_UNICAST, envelope::MAX_TREE_CHUNK);
                let outcome = atomically(&tx, || {
                    Self::handle(
                        &tx,
                        &self.id,
                        &del,
                        caps,
                        inline_limit,
                        chunk_size,
                        admin_min_interval_s,
                        &mut step_announce,
                        &mut step_announce_meta,
                        &mut step_announce_mailboxes,
                        &mut step_sent_mailboxes,
                    )
                });
                let changed = match outcome {
                    Ok(()) => {
                        stats.processed += 1;
                        announce_name.extend(step_announce);
                        announce_meta.extend(step_announce_meta);
                        announce_mailboxes.extend(step_announce_mailboxes);
                        for sent_tag in step_sent_mailboxes {
                            announce_mailboxes.remove(&sent_tag);
                        }
                        tx.total_changes() != before
                    }
                    Err(e) => {
                        // Record the refusal after rolling back MLS and queued actions.
                        stats.dropped += 1;
                        // A failed savepoint rolls back its effects. Preserve the receipt if the
                        // refusal itself changes recovery state outside that savepoint.
                        let marked_out_of_sync = if let Some(TooFarAhead(tag)) = e.downcast_ref() {
                            tx.execute(
                                "UPDATE conversations SET out_of_sync = 1 WHERE tag = ?1 AND out_of_sync = 0",
                                params![&tag.0[..]],
                            )? != 0
                        } else {
                            false
                        };
                        store::record_drop(
                            &tx,
                            &del.src.0,
                            &del.msg_id.0,
                            &format!("{e:#}"),
                            now_s(),
                        )?;
                        marked_out_of_sync
                    }
                };
                // Network and mailbox copies can arrive after daemon dedup expires.
                // Keep receipts for committed effects. An independently reoffered
                // delivery with no effects can be validated again.
                pending_ack = !changed;
                if pending_ack {
                    tx.execute(
                        "INSERT INTO pending_ack (slot, src, msg_id) VALUES (1, ?1, ?2)",
                        params![&del.src.0[..], &del.msg_id.0[..]],
                    )?;
                } else {
                    tx.execute(
                        "INSERT INTO processed (src, msg_id) VALUES (?1, ?2)",
                        params![&del.src.0[..], &del.msg_id.0[..]],
                    )?;
                }
                tx.commit()?;
                self.point("chat_sync_after_commit")?;
            }
            d.ack(del.src, del.msg_id)?;
            if pending_ack {
                self.point("chat_sync_after_ack")?;
                self.conn
                    .execute("DELETE FROM pending_ack WHERE slot = 1", [])?;
            }
            self.drain(d)?;
        }
        // Admin: commit any staged member Update proposals before sending
        // follow-up Name/GroupMeta/GroupMailboxes/retries so they encrypt in
        // the new epoch.
        let pcs_committed = self.commit_pending_updates()?;
        if pcs_committed > 0 {
            stats.pcs_actions += pcs_committed;
            self.drain(d)?;
        }
        if !announce_name.is_empty() || !announce_meta.is_empty() || !announce_mailboxes.is_empty()
        {
            let tx = self.conn.transaction()?;
            for tag in announce_name {
                Self::push_name(&tx, &self.id, tag)?;
            }
            for tag in announce_meta {
                Self::push_group_meta(&tx, &self.id, tag)?;
            }
            for tag in announce_mailboxes {
                Self::push_group_mailboxes(&tx, &self.id, tag)?;
            }
            tx.commit()?;
            self.drain(d)?;
        }
        // After the inbox, so an ack already waiting there settles its
        // message first.
        self.retry_due()?;
        self.drain(d)?;
        if self.maybe_retry_unconfirmed_mailboxes()? > 0 {
            self.drain(d)?;
        }
        // Periodic PCS rotation & automatic retry of stalled UpdateProposals.
        let pcs_auto = self.maybe_auto_pcs()?;
        if pcs_auto > 0 {
            stats.pcs_actions += pcs_auto;
            self.drain(d)?;
        }
        self.truncate_wal()?;
        Ok(stats)
    }

    /// Empty `chat.db-wal` if anything was written since the last time.
    /// `secure_delete` overwrites deleted messages and keys in `chat.db`
    /// only: the log keeps the pages they were on until SQLite reuses that
    /// part of it, which can be much later, or the app closes cleanly.
    fn truncate_wal(&mut self) -> Result<()> {
        let changes = self.conn.total_changes();
        if self.wal_truncated_at != Some(changes) {
            let busy: bool = self
                .conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
            if !busy {
                self.wal_truncated_at = Some(changes);
            }
        }
        Ok(())
    }

    fn reset_mailbox_join_retry(&mut self, tag: GroupTag, mb: NodeId, now: u32) {
        self.mailbox_join_retries.insert(
            (tag, mb),
            MailboxJoinRetry {
                next_at: now.saturating_add(MAILBOX_JOIN_BACKOFF_S[0]),
                attempts: 0,
            },
        );
    }

    /// For an open conversation administered by `me`, queue a `Join` refresh for
    /// every active unconfirmed (`removed = 0 AND confirmed = 0`) mailbox listed
    /// in `conv.mailboxes`. Returns the `(tag, mailbox)` pairs refreshed.
    fn queue_unconfirmed_mailbox_refreshes(
        tx: &rusqlite::Connection,
        me: NodeId,
        tag: GroupTag,
    ) -> Result<Vec<(GroupTag, NodeId)>> {
        let Some(conv) = store::conversation(tx, tag)? else {
            return Ok(Vec::new());
        };
        if conv.admin != me || conv.closed || conv.mailboxes.is_empty() {
            return Ok(Vec::new());
        }
        let unconfirmed = store::unconfirmed_mailboxes(tx, tag, &conv.mailboxes)?;
        let mut out = Vec::with_capacity(unconfirmed.len());
        for mb in unconfirmed {
            Action::queue_mailbox_refresh(tx, tag, mb)?;
            out.push((tag, mb));
        }
        Ok(out)
    }

    /// Bounded periodic `Join` retry for active unconfirmed mailboxes on open
    /// admin conversations: backs off `[60, 300, 900, 3600]` seconds, then
    /// stops until restart, mailbox list change, explicit refresh, or stalled
    /// outgoing delivery (spec/mls.md §5).
    fn maybe_retry_unconfirmed_mailboxes(&mut self) -> Result<usize> {
        let now = now_s();
        let active_unconfirmed =
            store::all_unconfirmed_admin_mailboxes(&self.conn, self.id.node_id())?;
        let active_set: BTreeSet<(GroupTag, NodeId)> = active_unconfirmed.iter().copied().collect();
        self.mailbox_join_retries
            .retain(|k, _| active_set.contains(k));
        if active_unconfirmed.is_empty() {
            return Ok(0);
        }
        let mut due = Vec::new();
        for key in active_unconfirmed {
            match self.mailbox_join_retries.get(&key) {
                None => {
                    self.mailbox_join_retries.insert(
                        key,
                        MailboxJoinRetry {
                            next_at: now.saturating_add(MAILBOX_JOIN_BACKOFF_S[0]),
                            attempts: 0,
                        },
                    );
                }
                Some(entry)
                    if entry.attempts < MAILBOX_JOIN_BACKOFF_S.len() && now >= entry.next_at =>
                {
                    due.push(key);
                }
                Some(_) => {}
            }
        }
        if due.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let mut outcomes = Vec::with_capacity(due.len());
        let mut queued = 0usize;
        for (tag, mb) in due {
            let inserted = Action::queue_mailbox_refresh(&tx, tag, mb)?;
            if inserted {
                queued += 1;
            }
            outcomes.push(((tag, mb), inserted));
        }
        tx.commit()?;
        for (key, inserted) in outcomes {
            if let Some(entry) = self.mailbox_join_retries.get_mut(&key) {
                if inserted {
                    entry.attempts += 1;
                    entry.next_at = MAILBOX_JOIN_BACKOFF_S
                        .get(entry.attempts)
                        .map_or(u32::MAX, |&delay| now.saturating_add(delay));
                } else if let Some(&delay) = MAILBOX_JOIN_BACKOFF_S.get(entry.attempts) {
                    entry.next_at = now.saturating_add(delay);
                }
            }
        }
        Ok(queued)
    }

    /// Every unacked `Text` past its deadline: that attempt failed
    /// (spec/delivery.md §5). It is sent again, or after the last attempt
    /// it is "not delivered".
    fn retry_due(&mut self) -> Result<()> {
        let now = now_s();
        let me = self.id.node_id();
        let tx = self.conn.transaction()?;
        let due: Vec<(Vec<u8>, Vec<u8>, u32)> = {
            let mut st = tx.prepare(
                "SELECT tag, msg_id, attempts FROM outgoing
                 WHERE state = 'pending' AND deadline <= ?1",
            )?;
            st.query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut refreshed_tags: BTreeSet<GroupTag> = BTreeSet::new();
        let mut refreshed_mailboxes: Vec<(GroupTag, NodeId)> = Vec::new();
        for (tag, msg_id, attempts) in due {
            let tag = GroupTag(tag.as_slice().try_into()?);
            let msg_id: [u8; 8] = msg_id.as_slice().try_into()?;
            if refreshed_tags.insert(tag) {
                refreshed_mailboxes
                    .extend(Self::queue_unconfirmed_mailbox_refreshes(&tx, me, tag)?);
            }
            // Isolate each retry in its own savepoint so one unjoined/restored
            // conversation cannot block retries or PCS for every other group (N11).
            if atomically(&tx, || {
                let state = if attempts >= MAX_ATTEMPTS {
                    Delivery::NotDelivered
                } else {
                    Self::attempt(&tx, &self.id, tag, msg_id)?
                };
                Self::set_delivery(&tx, tag, msg_id, state)
            })
            .is_err()
            {
                Self::set_delivery(&tx, tag, msg_id, Delivery::NotDelivered)?;
            }
        }
        // Finish deferred unsubscribes for superseded conversations whose
        // `Plain::Migrated` attempt has expired (spec/mls.md §5).
        let unsub_due: Vec<Vec<u8>> = {
            let mut st = tx.prepare(
                "SELECT tag FROM conversations
                 WHERE unsub_after IS NOT NULL AND unsub_after <= ?1",
            )?;
            st.query_map(params![now], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        for raw in unsub_due {
            let tag = GroupTag(raw.as_slice().try_into()?);
            Self::finish_deferred_unsub(&tx, tag)?;
        }
        tx.commit()?;
        for (tag, mb) in refreshed_mailboxes {
            self.reset_mailbox_join_retry(tag, mb, now);
        }
        Ok(())
    }

    fn delete_mls_group(tx: &rusqlite::Connection, tag: GroupTag) -> Result<()> {
        let gid = GroupId::from_slice(&tag.0);
        let provider = Provider::new(tx);
        if let Some(mut group) = MlsGroup::load(provider.storage(), &gid)? {
            let epoch = group.epoch();
            let own_leaf = group.own_leaf_index().u32();
            cleanup_uncommitted_own_leaves(&provider, &gid, None)?;
            group.delete(provider.storage())?;
            provider
                .storage()
                .delete_encryption_epoch_key_pairs(&gid, &epoch, own_leaf)?;
        }
        Ok(())
    }

    /// Delete the join for `tag`, if any, and the private keys of its
    /// KeyPackage, which no Welcome has used if it was still waiting.
    fn delete_join(tx: &rusqlite::Connection, tag: GroupTag) -> Result<()> {
        let knock: Option<Vec<u8>> = tx
            .query_row(
                "SELECT knock FROM joins WHERE tag = ?1",
                params![&tag.0[..]],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(knock) = knock {
            Provider::new(tx)
                .storage()
                .delete_key_package(&knock_key_package(&knock)?.1)?;
            tx.execute("DELETE FROM joins WHERE tag = ?1", params![&tag.0[..]])?;
        }
        Ok(())
    }

    /// Mark `old_tag` locally superseded by `new_tag`: close it, mark all
    /// local history read, clear pending/join/migration state, and detach any
    /// competing pending `accept_migration` rows referencing `old_tag`.
    fn supersede_old_tag(
        tx: &rusqlite::Connection,
        old_tag: GroupTag,
        new_tag: GroupTag,
    ) -> Result<()> {
        tx.execute(
            "UPDATE conversations
             SET superseded_by = ?2,
                 closed = 1,
                 out_of_sync = 0,
                 unsub_after = NULL,
                 migrate_net_id = NULL,
                 migrate_op_id = NULL,
                 pcs_pending_epoch = NULL,
                 pcs_pending_msg = NULL,
                 pcs_pending_queued = NULL,
                 pcs_pending_sent_at = NULL,
                 pcs_retry_count = 0,
                 pcs_backoff_until = 0,
                 read_seq = COALESCE((SELECT MAX(seq) FROM history WHERE tag = ?1), read_seq)
             WHERE tag = ?1",
            params![&old_tag.0[..], &new_tag.0[..]],
        )?;
        Self::delete_join(tx, old_tag)?;
        tx.execute(
            "UPDATE joins SET replaces_tag = NULL WHERE replaces_tag = ?1",
            params![&old_tag.0[..]],
        )?;
        tx.execute(
            "DELETE FROM pending WHERE tag = ?1",
            params![&old_tag.0[..]],
        )?;
        tx.execute(
            "DELETE FROM migrations WHERE old_tag = ?1",
            params![&old_tag.0[..]],
        )?;
        tx.execute(
            "UPDATE outgoing SET state = 'not_delivered', deadline = NULL, net_id = NULL
             WHERE tag = ?1 AND state = 'pending'",
            params![&old_tag.0[..]],
        )?;
        store::clear_oob_staging(tx, old_tag)?;
        store::clear_pending_updates(tx, old_tag)?;
        Ok(())
    }

    fn finish_deferred_unsub(tx: &rusqlite::Connection, tag: GroupTag) -> Result<()> {
        Self::delete_mls_group(tx, tag)?;
        Self::purge_group_actions(tx, tag)?;
        tx.execute(
            "UPDATE conversations
             SET unsub_after = NULL, migrate_net_id = NULL, migrate_op_id = NULL
             WHERE tag = ?1",
            params![&tag.0[..]],
        )?;
        Self::push(tx, &Action::Unsubscribe { tag })?;
        Ok(())
    }

    /// Send own `Text` `msg_id` again: the same text and id, encrypted in
    /// the current epoch, as a new network message (spec/mls.md §4).
    /// Returns its state: `Pending`, or why it wasn't sent (the
    /// conversation is closed or being left: `NotDelivered`; no ack applies
    /// in it any more: `Sent`).
    fn attempt(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        msg_id: [u8; 8],
    ) -> Result<Delivery> {
        let conv = store::conversation(tx, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        if conv.closed || store::join_state(tx, tag)?.as_deref() == Some("leaving") {
            return Ok(Delivery::NotDelivered);
        }
        if !Self::ack_applies(tx, &conv)? {
            return Ok(Delivery::Sent);
        }
        let (text, attachment): (Vec<u8>, Option<Vec<u8>>) = tx.query_row(
            "SELECT text, attachment FROM history WHERE tag = ?1 AND src = ?2 AND msg_id = ?3",
            params![&tag.0[..], &id.node_id().0[..], &msg_id[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let op = match attachment {
            Some(raw) => {
                let desc = AttachmentDescriptor::decode_body(&raw)?
                    .ok_or_else(|| anyhow!("stored attachment has unknown format"))?;
                Self::push_attachment(tx, id, tag, msg_id, &desc)?
            }
            None => Self::push_text(tx, id, tag, msg_id, &String::from_utf8(text)?)?,
        };
        tx.execute(
            "UPDATE outgoing SET attempts = attempts + 1, op_id = ?3, net_id = NULL,
               deadline = NULL WHERE tag = ?1 AND msg_id = ?2",
            params![&tag.0[..], &msg_id[..], &op[..]],
        )?;
        Ok(Delivery::Pending)
    }

    fn set_delivery(
        tx: &rusqlite::Connection,
        tag: GroupTag,
        msg_id: [u8; 8],
        state: Delivery,
    ) -> Result<()> {
        tx.execute(
            "UPDATE outgoing SET state = ?3 WHERE tag = ?1 AND msg_id = ?2",
            params![&tag.0[..], &msg_id[..], state.as_str()],
        )?;
        Ok(())
    }

    /// Whether a `Text` sent now gets an ack (spec/delivery.md §5): a
    /// mailbox's `Stored` if the group lists any, otherwise the
    /// recipient's `Ack`, in a two-person group only (as this node's
    /// group stands, in its current epoch).
    fn ack_applies(tx: &rusqlite::Connection, conv: &Conversation) -> Result<bool> {
        if !conv.mailboxes.is_empty() {
            return Ok(true);
        }
        let provider = Provider::new(tx);
        let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&conv.tag.0))?
            .ok_or_else(|| anyhow!("no MLS group"))?;
        Ok(group.members().count() == 2)
    }

    /// Encrypt `Text { msg_id, text }` in the group's current epoch and
    /// queue it, returning the action's id.
    fn push_text(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        msg_id: [u8; 8],
        text: &str,
    ) -> Result<[u8; 16]> {
        let msg = {
            let provider = Provider::new(tx);
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
                .ok_or_else(|| anyhow!("no MLS group"))?;
            let plain = Plain::Text {
                id: msg_id,
                text: text.to_owned(),
            };
            mls_bytes(&group.create_message(&provider, &MlsSigner(id), &plain.encode())?)?
        };
        let payload = Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()?;
        ensure!(
            payload.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
            "encrypted message exceeds network limit ({} > {} bytes)",
            payload.len(),
            crate::daemon::MAX_GROUP_PAYLOAD
        );
        Self::push(tx, &Action::SendGroup { tag, payload })
    }

    /// Encrypt `Attachment { msg_id, attachment }` in the group's current
    /// epoch and queue it, returning the action's id (spec/media.md §3).
    fn push_attachment(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        msg_id: [u8; 8],
        attachment: &AttachmentDescriptor,
    ) -> Result<[u8; 16]> {
        let msg = {
            let provider = Provider::new(tx);
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
                .ok_or_else(|| anyhow!("no MLS group"))?;
            let plain = Plain::Attachment {
                id: msg_id,
                attachment: Box::new(attachment.clone()),
            };
            mls_bytes(&group.create_message(&provider, &MlsSigner(id), &plain.encode())?)?
        };
        let payload = Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()?;
        ensure!(
            payload.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
            "encrypted attachment exceeds network limit ({} > {} bytes)",
            payload.len(),
            crate::daemon::MAX_GROUP_PAYLOAD
        );
        Self::push(tx, &Action::SendGroup { tag, payload })
    }

    /// Encrypt and queue this device's `Name` message in `tag`, if this device
    /// has a display name set and is an active, non-leaving member of `tag`
    /// (spec/mls.md §4, §6).
    fn push_name(tx: &rusqlite::Connection, id: &I, tag: GroupTag) -> Result<()> {
        let Some((name, version)) = store::own_name(tx)? else {
            return Ok(());
        };
        let Some(conv) = store::conversation(tx, tag)? else {
            return Ok(());
        };
        if conv.closed || store::join_state(tx, tag)?.as_deref() == Some("leaving") {
            return Ok(());
        }
        let msg = {
            let provider = Provider::new(tx);
            let Some(mut group) = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
            else {
                return Ok(());
            };
            if !group.is_active() {
                return Ok(());
            }
            let plain = Plain::Name {
                id: random(),
                version,
                name,
            };
            mls_bytes(&group.create_message(&provider, &MlsSigner(id), &plain.encode())?)?
        };
        let payload = Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()?;
        Self::push(tx, &Action::SendGroup { tag, payload })?;
        Ok(())
    }

    /// Encrypt and queue the admin's current `GroupMeta` in `tag`, when this
    /// node is the active admin and `meta_version > 0` (spec/mls.md §4).
    fn push_group_meta(tx: &rusqlite::Connection, id: &I, tag: GroupTag) -> Result<()> {
        let Some(conv) = store::conversation(tx, tag)? else {
            return Ok(());
        };
        if conv.closed || conv.admin != id.node_id() || conv.meta_version == 0 {
            return Ok(());
        }
        let meta = GroupMeta {
            version: conv.meta_version,
            name: conv.name,
            avatar: conv.avatar,
        };
        if meta.validate().is_err() {
            // Defensive: an older CLI-created conversation with a pre-v15
            // overlong/untrimmed name skips auto-announcing until edited.
            return Ok(());
        }
        let msg = {
            let provider = Provider::new(tx);
            let Some(mut group) = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
            else {
                return Ok(());
            };
            if !group.is_active() {
                return Ok(());
            }
            let plain = Plain::GroupMeta {
                id: random(),
                meta: Box::new(meta),
            };
            mls_bytes(&group.create_message(&provider, &MlsSigner(id), &plain.encode())?)?
        };
        let payload = Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()?;
        Self::push(tx, &Action::SendGroup { tag, payload })?;
        Ok(())
    }

    /// Encrypt and queue the admin's current `GroupMailboxes` in `tag`, when
    /// this node is the active admin, `mailboxes_version > 0`, and the group
    /// has at least one other active MLS member (spec/mls.md §4).
    fn push_group_mailboxes(tx: &rusqlite::Connection, id: &I, tag: GroupTag) -> Result<()> {
        let Some(conv) = store::conversation(tx, tag)? else {
            return Ok(());
        };
        if conv.closed || conv.admin != id.node_id() || conv.mailboxes_version == 0 {
            return Ok(());
        }
        let gm = GroupMailboxes {
            version: conv.mailboxes_version,
            mailboxes: conv.mailboxes,
        };
        gm.validate()?;
        let msg = {
            let provider = Provider::new(tx);
            let Some(mut group) = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
            else {
                return Ok(());
            };
            if !group.is_active() || group.members().count() <= 1 {
                return Ok(());
            }
            let plain = Plain::GroupMailboxes {
                id: random(),
                mailboxes: Box::new(gm),
            };
            mls_bytes(&group.create_message(&provider, &MlsSigner(id), &plain.encode())?)?
        };
        let payload = Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()?;
        Self::push(tx, &Action::SendGroup { tag, payload })?;
        Ok(())
    }

    /// Encrypt `Plain::Reaction` in the group's current epoch and queue it
    /// (spec/mls.md §4). Reactions are not acked or retried by chat.
    fn push_reaction(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        reaction: &ReactionPayload,
    ) -> Result<[u8; 16]> {
        let msg = {
            let provider = Provider::new(tx);
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
                .ok_or_else(|| anyhow!("no MLS group"))?;
            let plain = Plain::Reaction {
                id: random(),
                reaction: Box::new(reaction.clone()),
            };
            mls_bytes(&group.create_message(&provider, &MlsSigner(id), &plain.encode())?)?
        };
        let payload = Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()?;
        ensure!(
            payload.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
            "encrypted reaction exceeds network limit ({} > {} bytes)",
            payload.len(),
            crate::daemon::MAX_GROUP_PAYLOAD
        );
        Self::push(tx, &Action::SendGroup { tag, payload })
    }

    /// Send own `Text` `msg_id` again by hand, after it was "not
    /// delivered": the count of attempts starts again (spec/mls.md §4).
    pub fn retry(&mut self, tag: GroupTag, msg_id: [u8; 8], d: &mut impl Daemon) -> Result<()> {
        self.drain(d)?;
        let tx = self.conn.transaction()?;
        let state: String = tx
            .query_row(
                "SELECT state FROM outgoing WHERE tag = ?1 AND msg_id = ?2",
                params![&tag.0[..], &msg_id[..]],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| anyhow!("no such sent message"))?;
        let state = Delivery::parse(&state)?;
        ensure!(
            state == Delivery::NotDelivered,
            "only a message not delivered is retried (it is {})",
            state.as_str()
        );
        tx.execute(
            "UPDATE outgoing SET attempts = 0 WHERE tag = ?1 AND msg_id = ?2",
            params![&tag.0[..], &msg_id[..]],
        )?;
        let refreshed = Self::queue_unconfirmed_mailbox_refreshes(&tx, self.id.node_id(), tag)?;
        let state = Self::attempt(&tx, &self.id, tag, msg_id)?;
        ensure!(
            state == Delivery::Pending,
            "can't retry: the conversation is closed or being left, or no ack applies in it"
        );
        Self::set_delivery(&tx, tag, msg_id, state)?;
        tx.commit()?;
        let now = now_s();
        for (t, mb) in refreshed {
            self.reset_mailbox_join_retry(t, mb, now);
        }
        self.drain(d)?;
        Ok(())
    }

    /// Drop what waited too long for its epoch, recording each. No commit
    /// came to unlock it: if the admin sent it, its conversation is out of
    /// sync (spec/mls.md §7).
    fn purge_pending(&mut self) -> Result<()> {
        let tx = self.conn.transaction()?;
        let cutoff = now_s().saturating_sub(PENDING_MAX_AGE_S);
        let old: Vec<AgedRow> = {
            let mut st = tx.prepare(
                "SELECT p.src, p.msg_id, p.tag, c.admin IS p.src FROM pending p
                 LEFT JOIN conversations c ON c.tag = p.tag WHERE p.at < ?1",
            )?;
            st.query_map(params![cutoff], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        for (src, msg_id, tag, from_admin) in old {
            store::record_drop(
                &tx,
                &src,
                &msg_id,
                "aged out waiting for its epoch",
                now_s(),
            )?;
            if from_admin {
                store::set_out_of_sync(&tx, GroupTag(tag.as_slice().try_into()?), true)?;
            }
        }
        tx.execute("DELETE FROM pending WHERE at < ?1", params![cutoff])?;
        tx.execute("DELETE FROM welcome_staging WHERE at < ?1", params![cutoff])?;
        tx.execute("DELETE FROM tree_chunks WHERE at < ?1", params![cutoff])?;
        tx.commit()?;
        Ok(())
    }

    /// For a Knock this node (as admin) will accept: the new member's
    /// capabilities at its next version.
    fn caps_for_knock(
        &self,
        del: &AppDelivery,
        d: &mut impl Daemon,
    ) -> Result<Option<(Capability, Capability)>> {
        let Ok(Some(env)) = Envelope::decode_for(&del.payload, del.group) else {
            return Ok(None);
        };
        if !matches!(env.body, Body::Knock { .. }) {
            return Ok(None);
        }
        let Some(conv) = store::conversation(&self.conn, env.tag)? else {
            return Ok(None);
        };
        if conv.closed
            || conv.admin != self.id.node_id()
            || del.src == conv.admin
            || conv.mailboxes.contains(&del.src)
        {
            return Ok(None);
        }
        let Ok(version) = store::next_version(&self.conn, env.tag, del.src) else {
            return Ok(None);
        };
        let sub = d.issue_cap(conv.nonce, del.src, Right::Subscribe, version)?;
        let publ = d.issue_cap(conv.nonce, del.src, Right::Publish, version)?;
        Ok(Some((sub, publ)))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle(
        tx: &rusqlite::Connection,
        id: &I,
        del: &AppDelivery,
        caps: Option<(Capability, Capability)>,
        inline_limit: usize,
        chunk_size: usize,
        admin_min_interval_s: u32,
        announce: &mut BTreeSet<GroupTag>,
        announce_meta: &mut BTreeSet<GroupTag>,
        announce_mailboxes: &mut BTreeSet<GroupTag>,
        sent_mailboxes: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        if del.group.is_none() && del.payload.first() == Some(&STORED) {
            return Self::on_stored(tx, id, del);
        }
        if let Some((tag, cap_version)) = parse_join_refused(del) {
            return Self::on_full(tx, id, tag, del.src, cap_version, sent_mailboxes);
        }
        if let Some((tag, cap_version)) = parse_join_ack(del) {
            return Self::on_join_ack(tx, id, tag, del.src, cap_version);
        }
        let Some(env) = Envelope::decode_for(&del.payload, del.group)? else {
            return Ok(()); // not an MLS-layer type: ignored (spec/mls.md §3)
        };
        let tag = env.tag;
        match env.body {
            Body::Knock { proof, key_package } => {
                let (sub, publ) = caps.ok_or_else(|| {
                    anyhow!("knock refused (not administered, closed, self, or listed mailbox)")
                })?;
                Self::on_knock(
                    tx,
                    id,
                    tag,
                    del.src,
                    proof,
                    &key_package,
                    sub,
                    publ,
                    inline_limit,
                    chunk_size,
                    announce,
                    announce_meta,
                    announce_mailboxes,
                )
            }
            Body::Welcome {
                roots,
                mailboxes,
                subscribe,
                publish,
                welcome,
            } => Self::on_welcome(
                tx, id, tag, del.src, &welcome, roots, mailboxes, *subscribe, *publish, announce,
            ),
            Body::WelcomeOob {
                mailboxes,
                subscribe,
                publish,
                tree_hash,
                chunk_count,
                tree_cipher_len,
                welcome,
                ..
            } => Self::on_welcome_oob(
                tx,
                id,
                tag,
                del.src,
                &del.payload,
                &mailboxes,
                &welcome,
                *subscribe,
                *publish,
                tree_hash,
                chunk_count,
                tree_cipher_len,
                announce,
            ),
            Body::TreeChunk {
                tree_hash,
                chunk_idx,
                chunk_count,
                data,
            } => Self::on_tree_chunk(
                tx,
                id,
                tag,
                del.src,
                tree_hash,
                chunk_idx,
                chunk_count,
                &data,
                announce,
            ),
            Body::Commit { msg } => {
                Self::on_group_message(tx, id, tag, del, &msg, envelope::COMMIT, announce)?;
                Self::retry_pending(tx, id, tag, announce)
            }
            Body::App { msg } => {
                Self::on_group_message(tx, id, tag, del, &msg, envelope::APP, announce)
            }
            Body::Proposal { msg } => {
                Self::on_group_message(tx, id, tag, del, &msg, envelope::PROPOSAL, announce)
            }
            Body::MigrateOffer {
                new_tag,
                secret,
                reason,
                group_type,
            } => Self::on_migrate_offer(tx, id, tag, del.src, new_tag, secret, reason, group_type),
            Body::UpdateProposal { msg } => {
                Self::on_update_proposal(tx, id, tag, del.src, &msg, admin_min_interval_s)
            }
            Body::CommitBundle { proposals, commit } => {
                Self::on_commit_bundle(tx, id, tag, del, &proposals, &commit)?;
                Self::retry_pending(tx, id, tag, announce)
            }
            Body::KnockRefused { reason } => {
                // Only from the admin knocked on, and only while waiting
                // (spec/mls.md §5, A full group); ignored otherwise.
                if reason == envelope::KNOCK_REFUSED_FULL {
                    tx.execute(
                        "UPDATE joins SET group_full = 1
                         WHERE tag = ?1 AND admin = ?2 AND state IN ('pending', 'rejoining')",
                        params![&tag.0[..], &del.src.0[..]],
                    )?;
                }
                Ok(())
            }
        }
    }

    /// A unicast `MigrateOffer` from a group's admin (or, for `ADMIN_LOST`, a
    /// current member verified against `old_tag`'s live MLS roster;
    /// spec/mls.md §3, §5).
    #[allow(clippy::too_many_arguments)]
    fn on_migrate_offer(
        tx: &rusqlite::Connection,
        id: &I,
        old_tag: GroupTag,
        from: NodeId,
        new_tag: GroupTag,
        secret: [u8; 16],
        reason: u8,
        group_type: GroupType,
    ) -> Result<()> {
        let old = store::conversation(tx, old_tag)?
            .ok_or_else(|| anyhow!("migrate offer for unknown conversation"))?;
        ensure!(new_tag != old_tag, "migrate offer targets the same group");
        old.group_type.check_move_to(group_type)?;
        if reason == MIGRATE_REASON_ADMIN_LOST {
            if from == id.node_id()
                || old.superseded_by.is_some()
                || store::conversation(tx, new_tag)?.is_some()
            {
                return Ok(());
            }
            ensure!(
                !old.closed,
                "admin-lost migrate offer for a closed conversation"
            );
            ensure!(
                !old.out_of_sync,
                "admin-lost migrate offer for an out-of-sync conversation"
            );
            let provider = Provider::new(tx);
            let old_group =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_tag.0))?
                    .ok_or_else(|| anyhow!("no active MLS group for admin-lost migrate offer"))?;
            ensure!(
                old_group.is_active(),
                "admin-lost migrate offer for an inactive group"
            );
            ensure!(
                old_group
                    .members()
                    .any(|m| leaf_node_id(&m.credential, &m.signature_key) == Some(from)),
                "admin-lost migrate offer sender is not in the group roster"
            );
            if old.admin == id.node_id() {
                return Ok(());
            }
        } else {
            ensure!(
                from == old.admin,
                "unicast migrate offer not from the group admin"
            );
        }
        if from == id.node_id()
            || old.superseded_by.is_some()
            || store::conversation(tx, new_tag)?.is_some()
        {
            return Ok(());
        }
        store::put_migration(
            tx,
            &MigrationNotice {
                old_tag,
                new_tag,
                new_admin: from,
                secret,
                reason,
                from_node: from,
                received_at: now_s(),
                group_type,
            },
            old.admin,
        )?;
        Ok(())
    }

    /// A mailbox's `Stored` ack (spec/mailbox.md §5): taken only from a
    /// mailbox the group lists, and matched by the network id of the
    /// message's last attempt. The first ack settles a message; a late
    /// one turns "not delivered" into "stored".
    fn on_stored(tx: &rusqlite::Connection, id: &I, del: &AppDelivery) -> Result<()> {
        let p = &del.payload;
        ensure!(p.len() == STORED_LEN, "a Stored of the wrong length");
        let tag = GroupTag(p[1..17].try_into()?);
        ensure!(
            p[17..33] == id.node_id().0,
            "a Stored for another node's message"
        );
        let conv = store::conversation(tx, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        // Check whether a live re-home's `Plain::Migrated` is awaiting a
        // mailbox `Stored` ack. For ordinary archived admin conversations with
        // no pending migration send, ignore late `Stored` before the mailbox
        // list check (matching pre-rehome behavior).
        let migrate_net_id: Option<Vec<u8>> = tx
            .query_row(
                "SELECT migrate_net_id FROM conversations WHERE tag = ?1",
                params![&tag.0[..]],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if migrate_net_id.is_none() && conv.closed && conv.admin == id.node_id() {
            return Ok(());
        }
        ensure!(
            conv.mailboxes.contains(&del.src),
            "a Stored from a node the group doesn't list as a mailbox"
        );
        // If this `Stored` acknowledges a live re-home's `Plain::Migrated`,
        // finish the deferred unsubscribe immediately (spec/mls.md §5).
        if migrate_net_id.as_deref() == Some(&p[33..41]) {
            Self::finish_deferred_unsub(tx, tag)?;
            return Ok(());
        }
        if conv.closed && conv.admin == id.node_id() {
            return Ok(());
        }
        tx.execute(
            "UPDATE outgoing SET state = 'stored'
             WHERE tag = ?1 AND net_id = ?2 AND state IN ('pending', 'not_delivered')",
            params![&tag.0[..], &p[33..41]],
        )?;
        if conv.admin == id.node_id()
            && !conv.closed
            && store::outgoing_after_mailbox_added(tx, tag, &p[33..41], del.src)?
        {
            store::confirm_mailbox(tx, tag, del.src)?;
        }
        Ok(())
    }

    /// A mailbox's `JoinAck` confirming it committed `Join` at `cap_version`
    /// (spec/mailbox.md §3, spec/mls.md §5): marks the mailbox confirmed when
    /// active, unconfirmed, and matching `cur_ver`, and shortens pending
    /// outgoing message deadlines (with retries left) so messages that raced
    /// with `Join` + `Subscribe` retry promptly. Duplicate, stale, removed,
    /// non-admin, or closed deliveries write nothing so `processed` does not
    /// grow.
    fn on_join_ack(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        mailbox: NodeId,
        cap_version: u32,
    ) -> Result<()> {
        let Some(conv) = store::conversation(tx, tag)? else {
            return Ok(());
        };
        if conv.admin != id.node_id() || conv.closed {
            return Ok(());
        }
        let state = store::mailbox_state(tx, tag, mailbox)?;
        if let Some((_, true, _)) = state {
            return Ok(());
        }
        ensure!(
            conv.mailboxes.contains(&mailbox),
            "a JoinAck from a node the group doesn't list as a mailbox"
        );
        let Some((cur_ver, false, false)) = state else {
            return Ok(());
        };
        if cap_version != cur_ver {
            return Ok(());
        }
        store::confirm_mailbox(tx, tag, mailbox)?;
        let fast_deadline = now_s().saturating_add(JOIN_ACK_FAST_RETRY_S);
        tx.execute(
            "UPDATE outgoing SET deadline = ?2
             WHERE tag = ?1 AND state = 'pending' AND attempts < ?3
               AND deadline IS NOT NULL AND deadline > ?2",
            params![&tag.0[..], fast_deadline, MAX_ATTEMPTS],
        )?;
        Ok(())
    }

    /// A mailbox's `JoinRefused` (full, with `cap_version`) or legacy
    /// `Refused` (full) answering a `Join` this admin sent (spec/mailbox.md
    /// §3, spec/mls.md §5): drops the mailbox, revokes its subscribe
    /// capability, clears cached Welcomes, updates the daemon via
    /// `SetMailboxes`, and broadcasts `GroupMailboxes` when other active
    /// members exist. Ignored once a `JoinAck` or `Stored` ack confirmed that
    /// mailbox's current addition, or when `cap_version` is stale.
    fn on_full(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        mailbox: NodeId,
        cap_version: Option<u32>,
        sent_mailboxes: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        let mut conv =
            store::conversation(tx, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        // Only the admin acts on a full-mailbox refusal (spec/mailbox.md §2);
        // non-admins ignore it silently so a listed mailbox cannot spam
        // delivery failures on every member's node.
        if conv.admin != id.node_id() || conv.closed {
            return Ok(());
        }
        let state = store::mailbox_state(tx, tag, mailbox)?;
        // If this mailbox was already removed (e.g., dual-sent 0x15 + legacy
        // 0x14 for v1) or confirmed, ignore silently without recording a drop.
        if let Some((_, true, _)) = state {
            return Ok(());
        }
        ensure!(
            conv.mailboxes.contains(&mailbox),
            "a Refused from a node the group doesn't list as a mailbox"
        );
        let (cur_ver, removed, confirmed) = state.unwrap_or((1, false, false));
        if removed || confirmed {
            return Ok(());
        }
        match cap_version {
            Some(ver) => {
                if ver != cur_ver {
                    return Ok(());
                }
                // A pre-v23 re-add at the last capability version could not
                // renew its Join on upgrade. Only the admin can resolve an
                // ambiguous FULL before the next sequenced Stored confirms it.
                if ver == u32::MAX {
                    let sequenced_add: bool = tx.query_row(
                        "SELECT added_after_seq > 0 FROM group_mailboxes WHERE tag = ?1 AND node = ?2",
                        params![&tag.0[..], &mailbox.0[..]],
                        |r| r.get(0),
                    )?;
                    ensure!(
                        sequenced_add,
                        "mailbox capability version exhausted. Check this mailbox before removing it manually"
                    );
                }
            }
            None => {
                // Legacy 0x14 Refused(full) is accepted only before the first
                // Welcome at capability version 1 (spec/mailbox.md §3).
                if cur_ver != 1 {
                    return Ok(());
                }
                let welcomed: bool = tx
                    .query_row(
                        "SELECT 1 FROM members WHERE tag = ?1 LIMIT 1",
                        params![&tag.0[..]],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if welcomed {
                    return Ok(());
                }
            }
        }
        store::require_revocation_room(tx, tag, [mailbox])?;
        conv.mailboxes.retain(|m| *m != mailbox);
        store::mark_mailbox_removed(tx, tag, mailbox, true)?;
        store::clear_cached_welcomes(tx, tag)?;
        let has_others = {
            let provider = Provider::new(tx);
            MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
                .is_some_and(|g| g.is_active() && g.members().count() > 1)
        };
        if has_others {
            conv.mailboxes_version = conv
                .mailboxes_version
                .checked_add(1)
                .ok_or_else(|| anyhow!("group mailboxes version counter overflow"))?;
        }
        store::set_group_mailboxes(tx, tag, &conv.mailboxes, conv.mailboxes_version)?;
        Self::push(
            tx,
            &Action::SetMailboxes {
                tag,
                mailboxes: conv.mailboxes.clone(),
            },
        )?;
        if has_others {
            Self::push_group_mailboxes(tx, id, tag)?;
            sent_mailboxes.insert(tag);
        }
        Self::push(
            tx,
            &Action::Revoke {
                tag,
                nonce: conv.nonce,
                subject: mailbox,
                rights: vec![Right::Subscribe],
                version: cur_ver,
            },
        )?;
        Ok(())
    }

    fn push_tree_chunks(
        tx: &rusqlite::Connection,
        tag: GroupTag,
        dest: NodeId,
        tree_hash: [u8; 32],
        ciphertext: &[u8],
        chunk_size: usize,
    ) -> Result<u16> {
        ensure!(
            (1..=envelope::MAX_TREE_CHUNK).contains(&chunk_size),
            "invalid tree chunk size {chunk_size}"
        );
        let count = ciphertext.len().div_ceil(chunk_size);
        let chunk_count = u16::try_from(count).map_err(|_| anyhow!("too many tree chunks"))?;
        ensure!(
            (1..=envelope::MAX_TREE_CHUNKS).contains(&chunk_count),
            "OOB ratchet tree needs {chunk_count} chunks (max {})",
            envelope::MAX_TREE_CHUNKS
        );
        for (i, slice) in ciphertext.chunks(chunk_size).enumerate() {
            let payload = Envelope {
                tag,
                body: Body::TreeChunk {
                    tree_hash,
                    chunk_idx: i as u16,
                    chunk_count,
                    data: slice.to_vec(),
                },
            }
            .encode()?;
            ensure!(
                payload.len() <= crate::daemon::MAX_UNICAST,
                "TreeChunk exceeds {} bytes ({} B)",
                crate::daemon::MAX_UNICAST,
                payload.len()
            );
            Self::push(tx, &Action::SendTo { dest, payload })?;
        }
        Ok(chunk_count)
    }

    #[allow(clippy::too_many_arguments)]
    fn on_knock(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        joiner: NodeId,
        proof: [u8; 32],
        key_package: &[u8],
        sub: Capability,
        publ: Capability,
        inline_limit: usize,
        chunk_size: usize,
        announce: &mut BTreeSet<GroupTag>,
        announce_meta: &mut BTreeSet<GroupTag>,
        announce_mailboxes: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        let conv_check = store::conversation(tx, tag)?.ok_or_else(|| anyhow!("no conversation"))?;
        ensure!(
            joiner != conv_check.admin,
            "the admin cannot knock on its own group"
        );
        ensure!(
            !conv_check.mailboxes.contains(&joiner),
            "a listed mailbox cannot join as an MLS member"
        );
        // The offer: unexpired, and unused or already used by this node.
        let offers: Vec<(Vec<u8>, u32, Option<Vec<u8>>)> = {
            let mut st =
                tx.prepare("SELECT secret, expires, used_by FROM offers WHERE tag = ?1")?;
            st.query_map(params![&tag.0[..]], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        let me = id.node_id();
        let offer = offers
            .into_iter()
            .find_map(|(secret, expires, used_by)| {
                let o = Offer {
                    group_type: conv_check.group_type,
                    admin: me,
                    tag,
                    secret: secret.try_into().ok()?,
                    expires,
                };
                (o.proof(joiner) == proof).then_some((o, used_by))
            })
            .ok_or_else(|| anyhow!("knock without a valid offer"))?;
        let roster_status = store::offer_roster_status(tx, &offer.0.secret, joiner)?;
        let offer_used_by_joiner = match roster_status {
            Some(None) => bail!("node is not on this re-home offer's roster"),
            Some(Some(false)) => {
                ensure!(offer.0.expires >= now_s(), "offer expired");
                false
            }
            Some(Some(true)) => true,
            None => match &offer.1 {
                Some(u) if u.as_slice() != joiner.0 => {
                    bail!("offer already used by another node")
                }
                Some(_) => true,
                None => {
                    ensure!(offer.0.expires >= now_s(), "offer expired");
                    false
                }
            },
        };
        // Knocking again: a current member may, at any time, with its own
        // used offer or any valid one (its pending Knock may have been
        // superseded by a fresh offer after its Welcome was lost); a
        // removed member's old offer must not let it back in.
        let removed: Option<bool> = tx
            .query_row(
                "SELECT removed FROM members WHERE tag = ?1 AND node = ?2",
                params![&tag.0[..], &joiner.0[..]],
                |r| r.get(0),
            )
            .optional()?;
        let repeat = removed == Some(false);
        ensure!(
            repeat || !offer_used_by_joiner,
            "removed members can't rejoin with an old offer"
        );
        let kp = match MlsMessageIn::tls_deserialize_exact(key_package)?.extract() {
            MlsMessageBodyIn::KeyPackage(kp) => kp.validate(
                &openmls_rust_crypto::RustCrypto::default(),
                ProtocolVersion::Mls10,
            )?,
            _ => bail!("not a key package"),
        };
        // The KeyPackage must be bounded and belong to the knocking node:
        // credential names it, and its key hashes to it (N13).
        let group_type = conv_check.group_type;
        ensure!(
            kp.ciphersuite() == group_type.suite(),
            "key package isn't for a {} group",
            group_type.as_str()
        );
        let leaf = kp.leaf_node();
        group_type.check_leaf_size(leaf)?;
        let owner = leaf_node_id(leaf.credential(), leaf.signature_key().as_slice())
            .ok_or_else(|| anyhow!("key package credential doesn't match its key"))?;
        ensure!(owner == joiner, "key package belongs to another node");
        let provider = Provider::new(tx);
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
            .ok_or_else(|| anyhow!("no MLS group"))?;
        let existing = group
            .members()
            .find(|m| leaf_node_id(&m.credential, &m.signature_key) == Some(joiner))
            .map(|m| m.index);
        if repeat {
            // Nothing has changed (the group is in the recorded Welcome's
            // epoch, and this is the KeyPackage it was made for): replace any
            // still-queued copies and send the exact same Welcome (and its
            // canonical TreeChunks, if OOB). Otherwise the stale leaf is
            // replaced below.
            type SavedWelcome = (Option<Vec<u8>>, Option<i64>, Option<Vec<u8>>);
            let saved: Option<SavedWelcome> = tx
                .query_row(
                    "SELECT welcome, welcome_epoch, welcome_tree FROM members
                     WHERE tag = ?1 AND node = ?2",
                    params![&tag.0[..], &joiner.0[..]],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((Some(welcome), Some(epoch), welcome_tree)) = saved
                && u64::try_from(epoch).ok() == Some(group.epoch().as_u64())
                && welcome_is_for(&welcome, &kp.hash_ref(provider.crypto())?)?
            {
                Self::purge_bootstrap_actions(tx, tag, Some(joiner), false)?;
                Self::push(
                    tx,
                    &Action::SendTo {
                        dest: joiner,
                        payload: welcome.clone(),
                    },
                )?;
                if let Some(Envelope {
                    body:
                        Body::WelcomeOob {
                            tree_hash,
                            chunk_count,
                            ..
                        },
                    ..
                }) = Envelope::decode(&welcome)?
                {
                    let ct = welcome_tree
                        .ok_or_else(|| anyhow!("missing cached encrypted tree for WelcomeOob"))?;
                    // Canonical chunking: use the same fixed `chunk_size` so
                    // replayed chunks align identically with any already staged.
                    let emitted =
                        Self::push_tree_chunks(tx, tag, joiner, tree_hash, &ct, chunk_size)?;
                    ensure!(
                        emitted == chunk_count,
                        "replayed TreeChunk count mismatch ({emitted} vs {chunk_count})"
                    );
                }
                return Ok(());
            }
            // The earlier Welcome (and any TreeChunks) is superseded: drop it
            // if it never left, so the joiner can't join the stale leaf after
            // the new one.
            Self::purge_bootstrap_actions(tx, tag, Some(joiner), false)?;
        } else {
            ensure!(existing.is_none(), "already a member");
        }
        // Every member checks the KeyPackage this adds against its own clock
        // when it processes the commit, so only the lifetime that is valid on
        // every clock is added. Compared exactly: no clock is read.
        ensure!(
            *kp.life_time() == key_package_lifetime(),
            "key package doesn't carry the fixed lifetime (an older build's Knock)"
        );
        if !repeat {
            if group.members().count() >= group_type.max_members() {
                // The offer stays unused (spec/mls.md §5, A full group).
                let payload = Envelope {
                    tag,
                    body: Body::KnockRefused {
                        reason: envelope::KNOCK_REFUSED_FULL,
                    },
                }
                .encode()?;
                Self::push(
                    tx,
                    &Action::SendTo {
                        dest: joiner,
                        payload,
                    },
                )?;
                return Ok(());
            }
            let mut budget_subjects = store::revocation_budget_subjects(tx, tag)?;
            budget_subjects.insert(joiner);
            ensure!(
                budget_subjects.len() <= mesh_core::node::MAX_REVOCATIONS_PER_GROUP,
                "revocation limit reached ({} subjects per group); re-home the group before adding new members",
                mesh_core::node::MAX_REVOCATIONS_PER_GROUP
            );
        }
        let conv = store::conversation(tx, tag)?.ok_or_else(|| anyhow!("no conversation"))?;
        // Choose inline Welcome vs OOB WelcomeOob + TreeChunks based on whether
        // the inline Welcome fits `inline_limit` (MAX_UNICAST in production),
        // with an exact pre-merge fallback to OOB if the heuristic underestimates.
        let base_env = 1
            + 16
            + 1
            + 16 * conv.roots.len()
            + 1
            + 16 * conv.mailboxes.len()
            + 2 * mesh_core::msg::CAP_LEN;
        let tree_growth = kp.leaf_node().tls_serialized_len() + if repeat { 1024 } else { 128 };
        let est_inline =
            base_env + 450 + group.export_ratchet_tree().tls_serialized_len() + tree_growth;
        let mut use_inline = est_inline <= inline_limit;

        struct BuiltAdd {
            commit_env: Vec<u8>,
            welcome_mls: Vec<u8>,
            tree_hash: Option<[u8; 32]>,
        }
        let build_add =
            |group: &mut MlsGroup, inline: bool, key_pkg: KeyPackage| -> Result<BuiltAdd> {
                let bundle = group
                    .commit_builder()
                    .propose_removals(existing.filter(|_| repeat))
                    .propose_adds([key_pkg])
                    .force_self_update(false)
                    .load_psks(provider.storage())?
                    .create_group_info(!inline)
                    .use_ratchet_tree_extension(inline)
                    .build(provider.rand(), provider.crypto(), &MlsSigner(id), |_| true)?
                    .stage_commit(&provider)?;
                let tree_hash: Option<[u8; 32]> = if !inline {
                    let gi = bundle
                        .contents()
                        .2
                        .ok_or_else(|| anyhow!("an OOB add without a GroupInfo"))?;
                    Some(
                        gi.group_context()
                            .tree_hash()
                            .try_into()
                            .map_err(|_| anyhow!("unexpected ratchet tree hash length"))?,
                    )
                } else {
                    None
                };
                let welcome = bundle
                    .to_welcome_msg()
                    .ok_or_else(|| anyhow!("an add without a welcome"))?;
                let commit = bundle.into_commit();
                let commit_env = Envelope {
                    tag,
                    body: Body::Commit {
                        msg: mls_bytes(&commit)?,
                    },
                }
                .encode()?;
                let welcome_mls = mls_bytes(&welcome)?;
                Ok(BuiltAdd {
                    commit_env,
                    welcome_mls,
                    tree_hash,
                })
            };

        let mut built = build_add(&mut group, use_inline, kp.clone())?;
        let mut inline_env = None;
        if use_inline {
            let env = Envelope {
                tag,
                body: Body::Welcome {
                    roots: conv.roots.clone(),
                    mailboxes: conv.mailboxes.clone(),
                    subscribe: Box::new(sub.clone()),
                    publish: Box::new(publ.clone()),
                    welcome: built.welcome_mls.clone(),
                },
            }
            .encode()?;
            if env.len() <= inline_limit.min(crate::daemon::MAX_UNICAST) {
                inline_env = Some(env);
            } else {
                // Heuristic underestimated at the boundary: clear the staged
                // commit and rebuild once without inline ratchet_tree.
                group.clear_pending_commit(provider.storage())?;
                use_inline = false;
                built = build_add(&mut group, false, kp)?;
            }
        }
        let BuiltAdd {
            commit_env,
            welcome_mls,
            tree_hash,
        } = built;
        ensure!(
            commit_env.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
            "add commit exceeds {} bytes ({} B)",
            crate::daemon::MAX_GROUP_PAYLOAD,
            commit_env.len()
        );
        group.merge_pending_commit(&provider)?;
        Self::push(
            tx,
            &Action::SendGroup {
                tag,
                payload: commit_env,
            },
        )?;
        // Drop any stale queued MigrateOffer for this joiner before queuing
        // their Welcome on the same unicast stream.
        Self::purge_migrate_offer_actions(tx, None, Some(tag), Some(joiner))?;
        let (welcome_env, welcome_tree) = if use_inline {
            let env = inline_env.expect("encoded before merge");
            Self::push(
                tx,
                &Action::SendTo {
                    dest: joiner,
                    payload: env.clone(),
                },
            )?;
            (env, None)
        } else {
            let tree_hash = tree_hash.expect("set when !use_inline");
            let ct = encrypt_oob_tree(&group, provider.crypto(), tag, tree_hash)?;
            let count = ct.len().div_ceil(chunk_size);
            let chunk_count = u16::try_from(count).map_err(|_| anyhow!("too many tree chunks"))?;
            let tree_cipher_len =
                u32::try_from(ct.len()).map_err(|_| anyhow!("encrypted tree too large"))?;
            let env = Envelope {
                tag,
                body: Body::WelcomeOob {
                    roots: conv.roots,
                    mailboxes: conv.mailboxes,
                    subscribe: Box::new(sub.clone()),
                    publish: Box::new(publ),
                    tree_hash,
                    chunk_count,
                    tree_cipher_len,
                    welcome: welcome_mls,
                },
            }
            .encode()?;
            ensure!(
                env.len() <= crate::daemon::MAX_UNICAST,
                "WelcomeOob exceeds {} bytes ({} B)",
                crate::daemon::MAX_UNICAST,
                env.len()
            );
            Self::push(
                tx,
                &Action::SendTo {
                    dest: joiner,
                    payload: env.clone(),
                },
            )?;
            let emitted = Self::push_tree_chunks(tx, tag, joiner, tree_hash, &ct, chunk_size)?;
            ensure!(emitted == chunk_count, "tree chunk count mismatch");
            (env, Some(ct))
        };
        if roster_status.is_some() {
            store::mark_offer_roster_used(tx, &offer.0.secret, joiner)?;
        } else {
            tx.execute(
                "UPDATE offers SET used_by = ?1 WHERE secret = ?2",
                params![&joiner.0[..], &offer.0.secret[..]],
            )?;
        }
        // Mark `joiner` used on all roster-scoped offers for `tag` too so a
        // member who joined via an ordinary offer cannot later redeem an old
        // re-home secret after removal, and `pending_rehome_members` stays clean.
        store::mark_member_offer_roster_used(tx, tag, joiner)?;
        // Earlier epochs' cached encrypted trees and staged member updates are
        // no longer valid once the epoch advances.
        tx.execute(
            "UPDATE members SET welcome_tree = NULL WHERE tag = ?1",
            params![&tag.0[..]],
        )?;
        store::clear_pending_updates(tx, tag)?;
        let welcome_epoch =
            i64::try_from(group.epoch().as_u64()).context("MLS group epoch overflows i64")?;
        tx.execute(
            "INSERT INTO members (tag, node, version, removed, welcome, welcome_epoch, welcome_tree)
             VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6)
             ON CONFLICT (tag, node) DO UPDATE SET version = excluded.version, removed = 0,
               welcome = excluded.welcome, welcome_epoch = excluded.welcome_epoch,
               welcome_tree = excluded.welcome_tree",
            params![
                &tag.0[..],
                &joiner.0[..],
                sub.version,
                welcome_env,
                welcome_epoch,
                welcome_tree,
            ],
        )?;
        // Admin announces its own name and current group metadata in the new
        // epoch after adding/replacing a member (spec/mls.md §4).
        announce.insert(tag);
        announce_meta.insert(tag);
        announce_mailboxes.insert(tag);
        Ok(())
    }

    /// Check whether this node is currently waiting to join or rejoin `tag`
    /// from `from`. Returns `Ok(None)` when already joined/leaving (harmless
    /// duplicate), `Ok(Some((rejoining, expected_kp_ref)))` when eligible, or
    /// an error otherwise.
    fn check_join_eligible(
        tx: &rusqlite::Connection,
        tag: GroupTag,
        from: NodeId,
    ) -> Result<Option<(bool, KeyPackageRef)>> {
        let join: Option<(Vec<u8>, String, Vec<u8>)> = tx
            .query_row(
                "SELECT admin, state, knock FROM joins WHERE tag = ?1",
                params![&tag.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((admin, state, knock)) = join else {
            bail!("welcome for a conversation we didn't ask to join");
        };
        ensure!(admin == from.0, "welcome from a node we didn't knock on");
        let rejoining = match state.as_str() {
            // A re-sent Welcome / TreeChunk after we joined (or while leaving).
            "joined" | "leaving" => return Ok(None),
            "rejoining" => true,
            _ => false,
        };
        Ok(Some((rejoining, knock_key_package(&knock)?.1)))
    }

    /// Verify that a Welcome's `Subscribe` and `Publish` capabilities belong to
    /// `tag`, target `me`, carry the expected rights, have valid Ed25519
    /// signatures, and are signed by `from` (proving `from` owns `tag`'s admin
    /// key before committing state or queuing `GrantPublish`).
    fn verify_welcome_caps(
        tag: GroupTag,
        from: NodeId,
        me: NodeId,
        sub: &Capability,
        publ: &Capability,
    ) -> Result<()> {
        ensure!(
            sub.tag() == tag && publ.tag() == tag,
            "capabilities for another group"
        );
        ensure!(
            crate::crypto::Ed25519.node_id_of(&sub.admin_pub) == from
                && crate::crypto::Ed25519.node_id_of(&publ.admin_pub) == from,
            "welcome capabilities are not signed by the group admin"
        );
        ensure!(
            sub.valid_with(&crate::crypto::Ed25519, tag, me, Right::Subscribe),
            "invalid subscribe capability in welcome"
        );
        ensure!(
            publ.valid_with(&crate::crypto::Ed25519, tag, me, Right::Publish),
            "invalid publish capability in welcome"
        );
        Ok(())
    }

    /// Finalize a verified `StagedWelcome` (from either inline `Welcome` or
    /// reassembled `WelcomeOob` + `TreeChunk`s).
    #[allow(clippy::too_many_arguments)]
    fn finish_welcome(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        from: NodeId,
        staged: StagedWelcome,
        roots: Vec<NodeId>,
        mailboxes: Vec<NodeId>,
        sub: Capability,
        publ: Capability,
        rejoining: bool,
        announce: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        Self::verify_welcome_caps(tag, from, id.node_id(), &sub, &publ)?;
        let provider = Provider::new(tx);
        // The Welcome must be for this conversation, from its admin, and
        // every leaf's credential must name the hash of its key
        // (spec/mls.md §1). Its mailbox list must have at most 8 distinct
        // node ids and include neither the admin nor any Welcome member
        // (spec/mls.md §5).
        ensure!(
            staged.group_context().group_id().as_slice() == tag.0,
            "welcome for another group"
        );
        crate::app::check_mailboxes(&mailboxes, id.node_id())?;
        ensure!(
            !mailboxes.contains(&from),
            "welcome lists the group's admin as a mailbox"
        );
        let mut admin_in = false;
        for m in staged.members() {
            let node = leaf_node_id(&m.credential, &m.signature_key)
                .ok_or_else(|| anyhow!("a leaf's credential doesn't match its key"))?;
            ensure!(
                !mailboxes.contains(&node),
                "welcome lists an active group member as a mailbox"
            );
            admin_in |= node == from;
        }
        ensure!(admin_in, "admin is not in the group it welcomed us to");
        let group_type = GroupType::of_suite(staged.group_context().ciphersuite())?;
        let joined_epoch = staged.group_context().epoch().as_u64();
        ensure!(
            joined_epoch <= MAX_JOINED_EPOCH,
            "welcome epoch ({joined_epoch}) exceeds maximum supported epoch"
        );
        let joined_epoch = staged.into_group(&provider)?.epoch().as_u64();
        let existing_conv = store::conversation(tx, tag)?;
        ensure!(
            existing_conv
                .as_ref()
                .is_none_or(|c| c.superseded_by.is_none()),
            "conversation has already been moved"
        );
        let replaces_tag: Option<GroupTag> = tx
            .query_row(
                "SELECT replaces_tag FROM joins WHERE tag = ?1",
                params![&tag.0[..]],
                |r| r.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten()
            .map(|b| Ok::<_, anyhow::Error>(GroupTag(b.as_slice().try_into()?)))
            .transpose()?
            .filter(|&old| old != tag);
        let old_conv = match (existing_conv.is_none(), replaces_tag) {
            (true, Some(old)) => store::conversation(tx, old)?
                .filter(|c| c.superseded_by.is_none() && (c.admin != id.node_id() || c.closed)),
            _ => None,
        };
        let (name, meta_version, avatar, mailboxes_version, conv_replaces, conv_rehomed_at) =
            match &existing_conv {
                Some(c) => (
                    c.name.clone(),
                    c.meta_version,
                    c.avatar.clone(),
                    c.mailboxes_version,
                    c.replaces_tag,
                    c.rehomed_at,
                ),
                None => match &old_conv {
                    // Inherit the old conversation's name/avatar as an initial
                    // placeholder at meta_version 0 until the new admin's
                    // GroupMeta arrives.
                    Some(old) => (
                        old.name.clone(),
                        0,
                        old.avatar.clone(),
                        0,
                        Some(old.tag),
                        Some(now_s()),
                    ),
                    None => (String::new(), 0, GroupAvatar::None, 0, None, None),
                },
            };
        let newly_superseded = if existing_conv.is_none() {
            old_conv.as_ref().map(|c| c.tag)
        } else {
            None
        };
        store::put_conversation(
            tx,
            &Conversation {
                tag,
                name,
                nonce: sub.nonce,
                admin: from,
                roots: roots.clone(),
                mailboxes: mailboxes.clone(),
                closed: false,
                out_of_sync: false,
                joined_epoch,
                meta_version,
                avatar,
                mailboxes_version,
                replaces_tag: conv_replaces,
                superseded_by: None,
                rehomed_at: conv_rehomed_at,
                group_type,
            },
        )?;
        tx.execute(
            "UPDATE joins SET state = 'joined', replaces_tag = NULL WHERE tag = ?1",
            params![&tag.0[..]],
        )?;
        // Clear any pending migration notices pointing to `tag`, even if the
        // user joined `tag` out-of-band rather than through `accept_migration`.
        tx.execute(
            "DELETE FROM migrations WHERE new_tag = ?1",
            params![&tag.0[..]],
        )?;
        if let Some(old_tag) = newly_superseded {
            Self::supersede_old_tag(tx, old_tag, tag)?;
            Self::delete_mls_group(tx, old_tag)?;
            Self::purge_group_actions(tx, old_tag)?;
            Self::push(tx, &Action::Unsubscribe { tag: old_tag })?;
        }
        store::clear_oob_staging(tx, tag)?;
        store::clear_pending_updates(tx, tag)?;
        store::record_pcs_completed(tx, tag, now_s())?;
        Self::purge_update_proposal_actions(tx, tag)?;
        Self::push(
            tx,
            &Action::Subscribe {
                tag,
                roots,
                cap: sub,
                mailboxes,
            },
        )?;
        Self::push(tx, &Action::GrantPublish { cap: publ })?;
        if rejoining {
            // What waited for an epoch the new group has reached.
            Self::retry_pending(tx, id, tag, announce)?;
        }
        // Send our own `Name` once `Subscribe` and `GrantPublish` have drained
        // (at the end of `sync`, spec/mls.md §4).
        announce.insert(tag);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn on_welcome(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        from: NodeId,
        welcome: &[u8],
        roots: Vec<NodeId>,
        mailboxes: Vec<NodeId>,
        sub: Capability,
        publ: Capability,
        announce: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        let Some((rejoining, expected_kp)) = Self::check_join_eligible(tx, tag, from)? else {
            return Ok(());
        };
        Self::verify_welcome_caps(tag, from, id.node_id(), &sub, &publ)?;
        ensure!(
            welcome_msg_is_for(welcome, &expected_kp)?,
            "welcome does not target this conversation's KeyPackage"
        );
        let provider = Provider::new(tx);
        let welcome = match MlsMessageIn::tls_deserialize_exact(welcome)?.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => bail!("not a welcome"),
        };
        if rejoining {
            // The new leaf replaces the old one: the old group goes (back
            // again if this Welcome fails, with the rest of the step).
            let gid = GroupId::from_slice(&tag.0);
            if let Some(mut old) = MlsGroup::load(provider.storage(), &gid)? {
                cleanup_uncommitted_own_leaves(&provider, &gid, None)?;
                old.delete(provider.storage())?;
            }
        }
        // Skip wall-clock leaf lifetime validation on Welcome join so a leaf
        // older than 84 days (or device clock skew) cannot brick joins/rejoins (N9).
        let staged = StagedWelcome::build_from_welcome(&provider, &join_config(), welcome)?
            .skip_lifetime_validation()
            .build()?;
        Self::finish_welcome(
            tx, id, tag, from, staged, roots, mailboxes, sub, publ, rejoining, announce,
        )
    }

    /// Keep at most [`MAX_STAGED_TREE_HASHES`] distinct `tree_hash` buckets
    /// across `welcome_staging` and `tree_chunks` for `tag`, always preserving
    /// `keep_hash` (the bucket just written) and the most recently updated
    /// other bucket.
    fn prune_oob_staging(
        tx: &rusqlite::Connection,
        tag: GroupTag,
        keep_hash: &[u8; 32],
    ) -> Result<()> {
        let hashes: Vec<Vec<u8>> = {
            let mut st = tx.prepare(
                "SELECT tree_hash FROM (
                     SELECT tree_hash, at, rowid FROM welcome_staging WHERE tag = ?1
                     UNION ALL
                     SELECT tree_hash, at, rowid FROM tree_chunks WHERE tag = ?1
                 ) GROUP BY tree_hash ORDER BY MAX(at) DESC, MAX(rowid) DESC",
            )?;
            st.query_map(params![&tag.0[..]], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        if hashes.len() <= MAX_STAGED_TREE_HASHES {
            return Ok(());
        }
        let mut kept_other = 0usize;
        for h in hashes {
            if h.as_slice() == keep_hash {
                continue;
            }
            if kept_other < MAX_STAGED_TREE_HASHES - 1 {
                kept_other += 1;
                continue;
            }
            tx.execute(
                "DELETE FROM welcome_staging WHERE tag = ?1 AND tree_hash = ?2",
                params![&tag.0[..], &h],
            )?;
            tx.execute(
                "DELETE FROM tree_chunks WHERE tag = ?1 AND tree_hash = ?2",
                params![&tag.0[..], &h],
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn on_welcome_oob(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        from: NodeId,
        raw_envelope: &[u8],
        mailboxes: &[NodeId],
        welcome_mls: &[u8],
        sub: Capability,
        publ: Capability,
        tree_hash: [u8; 32],
        chunk_count: u16,
        tree_cipher_len: u32,
        announce: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        let Some((rejoining, expected_kp)) = Self::check_join_eligible(tx, tag, from)? else {
            return Ok(());
        };
        Self::verify_welcome_caps(tag, from, id.node_id(), &sub, &publ)?;
        crate::app::check_mailboxes(mailboxes, id.node_id())?;
        ensure!(
            !mailboxes.contains(&from),
            "WelcomeOob lists the group's admin as a mailbox"
        );
        ensure!(
            welcome_msg_is_for(welcome_mls, &expected_kp)?,
            "WelcomeOob does not target this conversation's KeyPackage"
        );
        // Drop any pre-staged chunks for this tree_hash whose metadata
        // disagrees with the WelcomeOob so stale/mismatched chunks cannot
        // poison completion.
        tx.execute(
            "DELETE FROM tree_chunks
             WHERE tag = ?1 AND tree_hash = ?2 AND (chunk_count != ?3 OR idx >= ?3)",
            params![&tag.0[..], &tree_hash[..], chunk_count],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO welcome_staging
             (tag, tree_hash, chunk_count, cipher_len, envelope, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &tag.0[..],
                &tree_hash[..],
                chunk_count,
                tree_cipher_len,
                raw_envelope,
                now_s(),
            ],
        )?;
        Self::prune_oob_staging(tx, tag, &tree_hash)?;
        Self::try_complete_oob_welcome(
            tx,
            id,
            tag,
            from,
            rejoining,
            &expected_kp,
            tree_hash,
            announce,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn on_tree_chunk(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        from: NodeId,
        tree_hash: [u8; 32],
        chunk_idx: u16,
        chunk_count: u16,
        data: &[u8],
        announce: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        let Some((rejoining, expected_kp)) = Self::check_join_eligible(tx, tag, from)? else {
            return Ok(());
        };
        // If WelcomeOob for this tree_hash is already staged, require exact
        // chunk_count agreement before inserting so a mismatched chunk cannot
        // poison the bucket.
        let staged_count: Option<u16> = tx
            .query_row(
                "SELECT chunk_count FROM welcome_staging
                 WHERE tag = ?1 AND tree_hash = ?2",
                params![&tag.0[..], &tree_hash[..]],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(expected) = staged_count {
            ensure!(
                expected == chunk_count,
                "TreeChunk count ({chunk_count}) disagrees with staged WelcomeOob ({expected})"
            );
        }
        let existing_count: Option<u16> = tx
            .query_row(
                "SELECT chunk_count FROM tree_chunks
                 WHERE tag = ?1 AND tree_hash = ?2 LIMIT 1",
                params![&tag.0[..], &tree_hash[..]],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(prev) = existing_count {
            ensure!(
                prev == chunk_count,
                "conflicting TreeChunk count ({chunk_count} vs {prev})"
            );
        }
        tx.execute(
            "INSERT OR REPLACE INTO tree_chunks
             (tag, tree_hash, idx, chunk_count, data, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &tag.0[..],
                &tree_hash[..],
                chunk_idx,
                chunk_count,
                data,
                now_s(),
            ],
        )?;
        Self::prune_oob_staging(tx, tag, &tree_hash)?;
        Self::try_complete_oob_welcome(
            tx,
            id,
            tag,
            from,
            rejoining,
            &expected_kp,
            tree_hash,
            announce,
        )
    }

    /// Complete an out-of-band Welcome join for `(tag, tree_hash)` once both
    /// `welcome_staging` and all matching `tree_chunks` have arrived. Runs
    /// inside the caller's `atomically()` savepoint so any decryption or
    /// validation failure rolls back `ProcessedWelcome`'s KeyPackage consumption.
    #[allow(clippy::too_many_arguments)]
    fn try_complete_oob_welcome(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        from: NodeId,
        rejoining: bool,
        expected_kp: &KeyPackageRef,
        tree_hash: [u8; 32],
        announce: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        let staged_row: Option<(u16, u32, Vec<u8>)> = tx
            .query_row(
                "SELECT chunk_count, cipher_len, envelope
                 FROM welcome_staging WHERE tag = ?1 AND tree_hash = ?2",
                params![&tag.0[..], &tree_hash[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((chunk_count, cipher_len, raw_env)) = staged_row else {
            return Ok(());
        };
        let chunks: Vec<(u16, u16, Vec<u8>)> = {
            let mut st = tx.prepare(
                "SELECT idx, chunk_count, data FROM tree_chunks
                 WHERE tag = ?1 AND tree_hash = ?2 ORDER BY idx",
            )?;
            st.query_map(params![&tag.0[..], &tree_hash[..]], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        if chunks.len() < usize::from(chunk_count) {
            return Ok(());
        }
        ensure!(
            chunks.len() == usize::from(chunk_count),
            "unexpected staged chunk count"
        );
        let mut ciphertext = Vec::with_capacity(cipher_len as usize);
        for (expected_idx, (idx, cnt, data)) in chunks.into_iter().enumerate() {
            ensure!(
                usize::from(idx) == expected_idx && cnt == chunk_count,
                "staged TreeChunk metadata mismatch"
            );
            ciphertext.extend_from_slice(&data);
        }
        ensure!(
            ciphertext.len() == cipher_len as usize,
            "reassembled OOB tree length {} does not match WelcomeOob ({cipher_len})",
            ciphertext.len()
        );
        let Some(Envelope {
            body:
                Body::WelcomeOob {
                    roots,
                    mailboxes,
                    subscribe,
                    publish,
                    welcome,
                    ..
                },
            ..
        }) = Envelope::decode(&raw_env)?
        else {
            bail!("staged WelcomeOob is malformed");
        };
        ensure!(
            welcome_msg_is_for(&welcome, expected_kp)?,
            "staged WelcomeOob does not target this conversation's KeyPackage"
        );
        let welcome = match MlsMessageIn::tls_deserialize_exact(&welcome)?.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => bail!("not a welcome"),
        };
        let provider = Provider::new(tx);
        let join = StagedWelcome::build_from_welcome(&provider, &join_config(), welcome)?;
        let processed = join.processed_welcome();
        ensure!(
            processed
                .unverified_group_info()
                .extensions()
                .ratchet_tree()
                .is_none(),
            "WelcomeOob must not carry an inline ratchet_tree extension"
        );
        let ctx = processed.unverified_group_info().group_context();
        ensure!(
            ctx.group_id().as_slice() == tag.0,
            "welcome for another group"
        );
        ensure!(
            ctx.tree_hash() == tree_hash,
            "WelcomeOob tree_hash does not match GroupInfo"
        );
        let tree = decrypt_oob_tree(processed, provider.crypto(), tag, &tree_hash, &ciphertext)?;
        if rejoining {
            let gid = GroupId::from_slice(&tag.0);
            if let Some(mut old) = MlsGroup::load(provider.storage(), &gid)? {
                cleanup_uncommitted_own_leaves(&provider, &gid, None)?;
                old.delete(provider.storage())?;
            }
        }
        let staged = join
            .with_ratchet_tree(tree)
            .skip_lifetime_validation()
            .build()?;
        Self::finish_welcome(
            tx, id, tag, from, staged, roots, mailboxes, *subscribe, *publish, rejoining, announce,
        )
    }

    /// Buffer a future-epoch group message (`App`, `Commit`, `Proposal`, or
    /// `CommitBundle`) in `pending` until a commit brings us to `epoch`
    /// (spec/mls.md §7).
    fn buffer_future_pending(
        tx: &rusqlite::Connection,
        conv: &Conversation,
        del: &AppDelivery,
        ours: u64,
        epoch: u64,
        kind: u8,
        bytes: &[u8],
    ) -> Result<()> {
        // The epoch in the header is unauthenticated until decryption:
        // only buffer what a near-future commit could unlock.
        if epoch > ours.saturating_add(MAX_EPOCHS_AHEAD) {
            // Only the admin commits, so only its traffic (its source
            // signed by the network) shows a missed commit: a member's
            // claim of a far epoch can't mark the group out of sync.
            ensure!(del.src == conv.admin, "epoch too far ahead");
            return Err(TooFarAhead(conv.tag).into());
        }
        let epoch_i64 = i64::try_from(epoch).context("future epoch overflows i64")?;
        // From an epoch we haven't reached: keep it for after the
        // commit that gets us there (bounded, and per sender).
        let n: i64 = tx.query_row(
            "SELECT count(*) FROM pending WHERE tag = ?1",
            params![&conv.tag.0[..]],
            |r| r.get(0),
        )?;
        ensure!(
            (n as usize) < MAX_PENDING,
            "too many messages from future epochs"
        );
        let from_sender: i64 = tx.query_row(
            "SELECT count(*) FROM pending WHERE tag = ?1 AND src = ?2",
            params![&conv.tag.0[..], &del.src.0[..]],
            |r| r.get(0),
        )?;
        ensure!(
            (from_sender as usize) < MAX_PENDING_PER_SENDER,
            "sender has too many pending"
        );
        let meta = del.meta.as_ref().map(DeliveryMeta::encode);
        tx.execute(
            "INSERT OR IGNORE INTO pending (src, msg_id, tag, epoch, kind, bytes, meta, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                &del.src.0[..],
                &del.msg_id.0[..],
                &conv.tag.0[..],
                epoch_i64,
                kind,
                bytes,
                meta,
                now_s()
            ],
        )?;
        Ok(())
    }

    /// A Commit (admin only), application message or Proposal on the
    /// group; `kind` is its envelope type.
    fn on_group_message(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        del: &AppDelivery,
        msg: &[u8],
        kind: u8,
        announce: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        let conv = store::conversation(tx, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(!conv.closed, "conversation closed");
        // Non-admin members never act on group `Proposal` envelopes; ignoring
        // them before MLS decryption keeps `total_changes() == 0` and prevents
        // a malicious member from burning handshake-ratchet generations ahead
        // of an admin `CommitBundle` (spec/mls.md §6).
        if kind == envelope::PROPOSAL && conv.admin != id.node_id() {
            return Ok(());
        }
        if kind == envelope::COMMIT {
            ensure!(del.src == conv.admin, "commit not from the admin");
        }
        let provider = Provider::new(tx);
        let gid = GroupId::from_slice(&tag.0);
        let mut group =
            MlsGroup::load(provider.storage(), &gid)?.ok_or_else(|| anyhow!("no MLS group"))?;
        let protocol = MlsMessageIn::tls_deserialize_exact(msg)?.try_into_protocol_message()?;
        // Only members send (spec/mls.md §1): no external commits or
        // proposals, so joining always goes through the admin.
        ensure!(!protocol.is_external(), "sender is not a member");
        let epoch = protocol.epoch().as_u64();
        let ours = group.epoch().as_u64();
        if epoch > ours {
            return Self::buffer_future_pending(tx, &conv, del, ours, epoch, kind, msg);
        }
        if kind == envelope::COMMIT && epoch < ours {
            // A commit we're already past (e.g. the one that added us).
            return Ok(());
        }
        if epoch < conv.joined_epoch {
            // From before we joined, e.g. a mailbox serving the log from
            // the start: never readable to us, so ignored, not dropped
            // (spec/mls.md §7). A false header epoch would fail
            // decryption anyway.
            return Ok(());
        }
        let processed = group.process_message(&provider, protocol)?;
        // MLS authenticated the sender's leaf; it must be the node the
        // network says published the message.
        let sender = group
            .members()
            .find(|m| &m.credential == processed.credential())
            .and_then(|m| leaf_node_id(&m.credential, &m.signature_key));
        ensure!(
            sender == Some(del.src),
            "MLS sender is not the publishing node"
        );
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => {
                ensure!(
                    kind == envelope::APP,
                    "application message in another envelope"
                );
                match Plain::decode(&m.into_bytes())? {
                    // A Text already held, by (sender, id), or locally
                    // deleted on this device, is dropped, and still acked:
                    // a lost ack heals at the retry.
                    Some(Plain::Text { id: msg_id, text }) => {
                        if !store::is_deleted(tx, tag, del.src, msg_id)? {
                            let meta = del.meta.as_ref().map(DeliveryMeta::encode);
                            tx.execute(
                                "INSERT OR IGNORE INTO history (tag, src, msg_id, text, meta, at)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                params![
                                    &tag.0[..],
                                    &del.src.0[..],
                                    &msg_id[..],
                                    text.as_bytes(),
                                    meta,
                                    now_s()
                                ],
                            )?;
                        }
                        // The recipient acks only in a two-person group no
                        // mailbox serves (spec/mls.md §4), and not while
                        // leaving: a leaving member sends no App (§6).
                        if conv.mailboxes.is_empty()
                            && group.members().count() == 2
                            && store::join_state(tx, tag)?.as_deref() != Some("leaving")
                        {
                            let ack = group.create_message(
                                &provider,
                                &MlsSigner(id),
                                &Plain::Ack { id: msg_id }.encode(),
                            )?;
                            Self::push(
                                tx,
                                &Action::SendGroup {
                                    tag,
                                    payload: Envelope {
                                        tag,
                                        body: Body::App {
                                            msg: mls_bytes(&ack)?,
                                        },
                                    }
                                    .encode()?,
                                },
                            )?;
                        }
                    }
                    Some(Plain::Attachment {
                        id: msg_id,
                        attachment,
                    }) => {
                        if !store::is_deleted(tx, tag, del.src, msg_id)? {
                            let raw = attachment.encode_body();
                            let meta = del.meta.as_ref().map(DeliveryMeta::encode);
                            tx.execute(
                                "INSERT OR IGNORE INTO history (tag, src, msg_id, text, attachment, meta, at)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                                params![
                                    &tag.0[..],
                                    &del.src.0[..],
                                    &msg_id[..],
                                    attachment.caption.as_bytes(),
                                    &raw,
                                    meta,
                                    now_s()
                                ],
                            )?;
                        }
                        if conv.mailboxes.is_empty()
                            && group.members().count() == 2
                            && store::join_state(tx, tag)?.as_deref() != Some("leaving")
                        {
                            let ack = group.create_message(
                                &provider,
                                &MlsSigner(id),
                                &Plain::Ack { id: msg_id }.encode(),
                            )?;
                            Self::push(
                                tx,
                                &Action::SendGroup {
                                    tag,
                                    payload: Envelope {
                                        tag,
                                        body: Body::App {
                                            msg: mls_bytes(&ack)?,
                                        },
                                    }
                                    .encode()?,
                                },
                            )?;
                        }
                    }
                    Some(Plain::Ack { id: msg_id }) => {
                        // Taken only where an ack applies, so only from the
                        // one other member (spec/delivery.md §5): in a group
                        // of three, or one a mailbox serves, an Ack is
                        // refused.
                        ensure!(
                            conv.mailboxes.is_empty()
                                && group.members().count() == 2
                                && del.src != id.node_id(),
                            "an ack where no ack applies"
                        );
                        // Acks are never acknowledged. The first ack settles
                        // a message; a late one turns "not delivered" into
                        // "delivered" (spec/delivery.md §5).
                        tx.execute(
                            "UPDATE outgoing SET state = 'delivered' WHERE tag = ?1 AND msg_id = ?2
                               AND state IN ('pending', 'not_delivered')",
                            params![&tag.0[..], &msg_id[..]],
                        )?;
                    }
                    // A mailbox pull can return our own past messages; keep
                    // only others' names in `names` (spec/mls.md §4).
                    Some(Plain::Name { version, name, .. }) if del.src != id.node_id() => {
                        store::put_name(tx, del.src, &name, version)?;
                    }
                    Some(Plain::GroupMeta { meta, .. }) => {
                        ensure!(del.src == conv.admin, "group metadata not from the admin");
                        if del.src != id.node_id() {
                            store::put_group_meta(tx, tag, &meta.name, &meta.avatar, meta.version)?;
                        }
                    }
                    Some(Plain::GroupMailboxes { mailboxes: gm, .. }) => {
                        ensure!(del.src == conv.admin, "group mailboxes not from the admin");
                        ensure!(
                            !gm.mailboxes.contains(&conv.admin),
                            "group mailboxes lists the admin"
                        );
                        crate::app::check_mailboxes(&gm.mailboxes, id.node_id())?;
                        for m in group.members() {
                            if let Some(node) = leaf_node_id(&m.credential, &m.signature_key) {
                                ensure!(
                                    !gm.mailboxes.contains(&node),
                                    "group mailboxes lists an active group member"
                                );
                            }
                        }
                        if del.src != id.node_id()
                            && store::put_group_mailboxes(tx, tag, &gm.mailboxes, gm.version)?
                            && gm.mailboxes != conv.mailboxes
                        {
                            Self::push(
                                tx,
                                &Action::SetMailboxes {
                                    tag,
                                    mailboxes: gm.mailboxes,
                                },
                            )?;
                        }
                    }
                    Some(Plain::Migrated {
                        new_tag,
                        new_admin,
                        secret,
                        reason,
                        group_type,
                        ..
                    }) => {
                        ensure!(new_tag != tag, "migration targets the same group");
                        conv.group_type.check_move_to(group_type)?;
                        if reason == MIGRATE_REASON_ADMIN_HANDOFF {
                            ensure!(
                                del.src == conv.admin,
                                "admin handoff migration not from the admin"
                            );
                        } else if reason == MIGRATE_REASON_ADMIN_LOST {
                            ensure!(
                                new_admin == del.src,
                                "admin-lost migration must name its sender as new admin"
                            );
                        }
                        if del.src != id.node_id()
                            && conv.admin != id.node_id()
                            && conv.superseded_by.is_none()
                            && store::conversation(tx, new_tag)?.is_none()
                        {
                            store::put_migration(
                                tx,
                                &MigrationNotice {
                                    old_tag: tag,
                                    new_tag,
                                    new_admin,
                                    secret,
                                    reason,
                                    from_node: del.src,
                                    received_at: now_s(),
                                    group_type,
                                },
                                conv.admin,
                            )?;
                        }
                    }
                    // Applies to both others' reactions and any newer self-sent
                    // reaction recovered from a mailbox pull after restore
                    // (`put_reaction` ignores `version <= stored`).
                    Some(Plain::Reaction { reaction, .. }) => {
                        if !store::is_deleted(tx, tag, reaction.target_src, reaction.target_msg_id)?
                        {
                            store::put_reaction(
                                tx,
                                tag,
                                reaction.target_src,
                                reaction.target_msg_id,
                                del.src,
                                reaction.version,
                                &reaction.emoji,
                                now_s(),
                            )?;
                        }
                    }
                    Some(Plain::Name { .. }) | None => {} // self-sent Name or unknown types ignored
                }
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                ensure!(kind == envelope::COMMIT, "commit in another envelope");
                let added = staged.add_proposals().next().is_some();
                // Every leaf the commit adds or changes must be bound to
                // its node (spec/mls.md §1), as in a Welcome.
                let adds = staged
                    .add_proposals()
                    .map(|p| p.add_proposal().key_package().leaf_node().clone());
                let updates = staged
                    .update_proposals()
                    .map(|p| p.update_proposal().leaf_node().clone());
                for leaf in adds
                    .chain(updates)
                    .chain(staged.update_path_leaf_node().cloned())
                {
                    conv.group_type.check_leaf_size(&leaf)?;
                    ensure!(
                        leaf_node_id(leaf.credential(), leaf.signature_key().as_slice()).is_some(),
                        "a commit leaf's credential doesn't match its key"
                    );
                }
                // A commit that removes this node's leaf and adds one for it
                // replaced the leaf: the admin took a late copy of the Knock
                // this node joined with for knocking again, and the
                // KeyPackage it added is spent (spec/mls.md §6, Closing).
                let replaced = staged.self_removed()
                    && staged.add_proposals().any(|p| {
                        let leaf = p.add_proposal().key_package().leaf_node();
                        leaf_node_id(leaf.credential(), leaf.signature_key().as_slice())
                            == Some(id.node_id())
                    });
                // Removed: our keys for the epoch the commit leaves aren't
                // covered by deleting the group, so they go explicitly.
                let before = staged
                    .self_removed()
                    .then(|| (group.epoch(), group.own_leaf_index().u32()));
                let prev_epoch = group.epoch().as_u64();
                let prev_pcs = store::pcs_state(tx, tag)?;
                cleanup_uncommitted_own_leaves(&provider, &gid, None)?;
                group.merge_staged_commit(&provider, *staged)?;
                store::set_out_of_sync(tx, tag, false)?;
                let leaving = store::join_state(tx, tag)?.as_deref() == Some("leaving");
                if !group.is_active() {
                    // Closed for good: no MLS secrets of it stay on disk
                    // (a rejoin starts from a fresh Welcome).
                    group.delete(provider.storage())?;
                    if let Some((epoch, leaf)) = before {
                        provider
                            .storage()
                            .delete_encryption_epoch_key_pairs(&gid, &epoch, leaf)?;
                    }
                    tx.execute(
                        "UPDATE conversations SET closed = 1 WHERE tag = ?1",
                        params![&tag.0[..]],
                    )?;
                    store::clear_oob_staging(tx, tag)?;
                    store::clear_pcs_pending(tx, tag, None)?;
                    Self::purge_update_proposal_actions(tx, tag)?;
                    if leaving {
                        // Removed, as asked: done with the group.
                        Self::push(tx, &Action::Unsubscribe { tag })?;
                    } else if replaced {
                        // Not removed by choice: knock again with a fresh
                        // KeyPackage. Only from `joined`: while rejoining,
                        // the commit that replaces the leaf is the answer
                        // to the Knock already stored, and its Welcome is
                        // on the way.
                        let join: Option<(Vec<u8>, String, Vec<u8>)> = tx
                            .query_row(
                                "SELECT admin, state, knock FROM joins WHERE tag = ?1",
                                params![&tag.0[..]],
                                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                            )
                            .optional()?;
                        if let Some((admin, state, knock)) = join
                            && state == "joined"
                        {
                            let knock = Self::start_rejoin(tx, id, tag, &knock)?;
                            Self::push(
                                tx,
                                &Action::SendTo {
                                    dest: NodeId(admin.as_slice().try_into()?),
                                    payload: knock,
                                },
                            )?;
                        }
                    }
                    return Ok(());
                }
                if prev_pcs.as_ref().and_then(|s| s.pending_epoch) == Some(prev_epoch) {
                    let backoff = now_s().saturating_add(pcs_crossed_backoff(
                        tag,
                        id.node_id(),
                        group.epoch().as_u64(),
                    ));
                    store::clear_pcs_pending(tx, tag, Some(backoff))?;
                    Self::purge_update_proposal_actions(tx, tag)?;
                } else if prev_pcs.as_ref().and_then(|s| s.pending_epoch).is_some() {
                    store::clear_pcs_pending(tx, tag, None)?;
                    Self::purge_update_proposal_actions(tx, tag)?;
                }
                if leaving {
                    // The commit wasn't our removal, and our proposal
                    // died with the old epoch: propose in the new one.
                    drop(group);
                    Self::propose_leaving(tx, id, tag)?;
                } else if added {
                    // Someone joined or replaced their leaf: announce our name
                    // once at the end of `sync` (spec/mls.md §4).
                    announce.insert(tag);
                }
            }
            ProcessedMessageContent::ProposalMessage(p) => {
                ensure!(kind == envelope::PROPOSAL, "proposal in another envelope");
                // Only a member's removal of its own leaf (spec/mls.md §6).
                let own = match (p.sender(), p.proposal()) {
                    (Sender::Member(from), Proposal::Remove(r)) => r.removed() == *from,
                    _ => false,
                };
                ensure!(own, "a proposal other than a self-removal");
                // The admin commits it as a removal; other members leave
                // proposals to the admin.
                if conv.admin == id.node_id() {
                    drop(group);
                    Self::remove_member(tx, id, &conv, del.src)?;
                }
            }
            other => bail!("unexpected content {other:?}"),
        }
        Ok(())
    }

    /// Messages that waited for an epoch we have now reached, oldest
    /// first, one at a time (a pending commit can unlock more).
    fn retry_pending(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        announce: &mut BTreeSet<GroupTag>,
    ) -> Result<()> {
        for _ in 0..MAX_RETRY_PENDING_ITERS {
            let epoch = {
                let provider = Provider::new(tx);
                match MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))? {
                    Some(g) if g.is_active() => g.epoch().as_u64(),
                    _ => return Ok(()),
                }
            };
            let epoch_i64 = i64::try_from(epoch).context("MLS group epoch overflows i64")?;
            let row: Option<PendingRow> = tx
                .query_row(
                    "SELECT src, msg_id, kind, bytes, meta FROM pending WHERE tag = ?1 AND epoch <= ?2
                     ORDER BY epoch, at LIMIT 1",
                    params![&tag.0[..], epoch_i64],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((src, msg_id, kind, bytes, meta)) = row else {
                return Ok(());
            };
            tx.execute(
                "DELETE FROM pending WHERE src = ?1 AND msg_id = ?2",
                params![&src, &msg_id],
            )?;
            let meta = meta
                .as_deref()
                .map(DeliveryMeta::decode)
                .transpose()?
                .flatten();
            let del = AppDelivery {
                msg_id: MsgId(msg_id.as_slice().try_into()?),
                src: NodeId(src.as_slice().try_into()?),
                group: Some(tag),
                payload: if kind == envelope::COMMIT_BUNDLE {
                    bytes.clone()
                } else {
                    Vec::new()
                },
                meta,
            };
            // A pending message that still fails is dropped with a reason,
            // and leaves no state behind. Reject re-buffering if its header
            // epoch is still ahead of `epoch` (defense against corrupted rows).
            let mut step_announce = BTreeSet::new();
            match atomically(tx, || {
                let res = if kind == envelope::COMMIT_BUNDLE {
                    match Envelope::decode_for(&bytes, Some(tag))? {
                        Some(Envelope {
                            body: Body::CommitBundle { proposals, commit },
                            ..
                        }) => Self::on_commit_bundle(tx, id, tag, &del, &proposals, &commit),
                        _ => bail!("pending commit bundle is malformed"),
                    }
                } else {
                    Self::on_group_message(tx, id, tag, &del, &bytes, kind, &mut step_announce)
                };
                res?;
                let still_pending: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM pending WHERE src = ?1 AND msg_id = ?2)",
                    params![&src, &msg_id],
                    |r| r.get(0),
                )?;
                if still_pending {
                    bail!("pending row epoch still ahead of current group epoch");
                }
                Ok(())
            }) {
                Ok(()) => announce.extend(step_announce),
                Err(e) => {
                    store::record_drop(tx, &src, &msg_id, &format!("{e:#}"), now_s())?;
                }
            }
        }
        Ok(())
    }

    /// Manually trigger a post-compromise security (PCS) leaf-key rotation for
    /// conversation `tag` (spec/mls.md §6):
    /// - **Non-admin member:** generates (or idempotently re-sends within the
    ///   same epoch) a unicast `UpdateProposal` to the admin.
    /// - **Admin:** commits any staged member `UpdateProposal`s together with
    ///   its own `UpdatePath` via `CommitBundle`, or—if none are valid—commits
    ///   an admin-only `UpdatePath` via standard `Commit` (type `3`).
    pub fn rotate_key(&mut self, tag: GroupTag, d: &mut impl Daemon) -> Result<()> {
        self.drain(d)?;
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(!conv.closed, "conversation closed");
        ensure!(!conv.out_of_sync, "conversation out of sync");
        let me = self.id.node_id();
        let now = now_s();
        let tx = self.conn.transaction()?;
        if conv.admin == me {
            let member_count = {
                let provider = Provider::new(&tx);
                let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
                    .ok_or_else(|| anyhow!("no MLS group"))?;
                ensure!(group.is_active(), "MLS group is not active");
                group.members().count()
            };
            ensure!(
                member_count > 1,
                "cannot rotate keys in a group with no other members"
            );
            if !Self::commit_pending_updates_for_group(&tx, &self.id, tag, now)? {
                let committed = Self::admin_self_update_for_group(&tx, &self.id, tag, now)?;
                ensure!(committed, "failed to rotate admin key");
            }
        } else {
            let state = store::join_state(&tx, tag)?;
            ensure!(
                state.as_deref() == Some("joined"),
                "cannot rotate keys while not a joined member (state {state:?})"
            );
            Self::propose_self_update_in_tx(&tx, &self.id, &conv, now, false)?;
        }
        tx.commit()?;
        self.drain(d)?;
        Ok(())
    }

    /// Create (or idempotently re-send within the same epoch) a member's
    /// unicast `UpdateProposal` to `conv.admin` (spec/mls.md §6).
    fn propose_self_update_in_tx(
        tx: &rusqlite::Connection,
        id: &I,
        conv: &Conversation,
        now: u32,
        is_auto_retry: bool,
    ) -> Result<()> {
        let tag = conv.tag;
        let gid = GroupId::from_slice(&tag.0);
        let cur_epoch = {
            let provider = Provider::new(tx);
            let group =
                MlsGroup::load(provider.storage(), &gid)?.ok_or_else(|| anyhow!("no MLS group"))?;
            ensure!(group.is_active(), "MLS group is not active");
            group.epoch().as_u64()
        };
        let pcs = store::pcs_state(tx, tag)?;
        let (msg_bytes, queued_bytes, next_retry_count) = if let Some(ref st) = pcs
            && st.pending_epoch == Some(cur_epoch)
            && let (Some(saved), Some(queued)) = (&st.pending_msg, &st.pending_queued)
        {
            let next_count = if is_auto_retry {
                st.retry_count.saturating_add(1).min(PCS_MAX_AUTO_RETRIES)
            } else {
                st.retry_count
            };
            (saved.clone(), queued.clone(), next_count)
        } else {
            let provider = Provider::new(tx);
            // Defense-in-depth: prune any stale uncommitted own-leaf keypairs
            // before generating a fresh update so at most one uncommitted
            // OwnLeafNode exists per group.
            cleanup_uncommitted_own_leaves(&provider, &gid, None)?;
            provider.storage().delete_own_leaf_nodes(&gid)?;
            let mut group =
                MlsGroup::load(provider.storage(), &gid)?.ok_or_else(|| anyhow!("no MLS group"))?;
            let (msg, proposal_ref) = group.propose_self_update(
                &provider,
                &MlsSigner(id),
                LeafNodeParameters::builder()
                    .with_capabilities(leaf_capabilities(group.ciphersuite()))
                    .build(),
            )?;
            let queued_bytes = {
                let qp = group
                    .pending_proposals()
                    .find(|p| p.proposal_reference_ref() == &proposal_ref)
                    .ok_or_else(|| anyhow!("missing newly created self-update proposal"))?;
                serde_json::to_vec(qp)?
            };
            // Remove the QueuedProposal from OpenMLS's proposal_store while
            // keeping the generated HPKE keypair in `openmls_own_leaf_nodes` /
            // `openmls_encryption_keys`: OpenMLS's `create_message` refuses to
            // encrypt application messages while `proposal_store` is non-empty,
            // which would block sending whenever the admin is offline. We
            // re-insert `queued_bytes` atomically inside `on_commit_bundle`.
            group.remove_pending_proposal(provider.storage(), &proposal_ref)?;
            (mls_bytes(&msg)?, queued_bytes, 0)
        };
        let payload = Envelope {
            tag,
            body: Body::UpdateProposal {
                msg: msg_bytes.clone(),
            },
        }
        .encode()?;
        store::set_pcs_pending(
            tx,
            tag,
            cur_epoch,
            &msg_bytes,
            &queued_bytes,
            now,
            next_retry_count,
        )?;
        Self::purge_update_proposal_actions(tx, tag)?;
        Self::push(
            tx,
            &Action::SendTo {
                dest: conv.admin,
                payload,
            },
        )?;
        Ok(())
    }

    /// Admin: validate and stage an incoming unicast `UpdateProposal` from an
    /// active non-admin member into `pending_updates` without mutating
    /// OpenMLS's proposal store (spec/mls.md §6).
    ///
    /// All quiet-ignore checks run before entering the rollback savepoint so
    /// SQLite's monotonic `total_changes()` stays 0 and ignored deliveries use
    /// `pending_ack` rather than leaking permanent rows into `processed`.
    fn on_update_proposal(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        from: NodeId,
        msg: &[u8],
        admin_min_interval_s: u32,
    ) -> Result<()> {
        let Some(conv) = store::conversation(tx, tag)? else {
            return Ok(());
        };
        let me = id.node_id();
        if conv.closed || conv.admin != me || from == me {
            return Ok(());
        }
        conv.group_type.check_update_proposal_size(msg)?;
        let gid = GroupId::from_slice(&tag.0);
        let (cur_epoch, sender_leaf) = {
            let provider = Provider::new(tx);
            let Some(group) = MlsGroup::load(provider.storage(), &gid)? else {
                return Ok(());
            };
            if !group.is_active() {
                return Ok(());
            }
            let Some(member) = group
                .members()
                .find(|m| leaf_node_id(&m.credential, &m.signature_key) == Some(from))
            else {
                return Ok(());
            };
            (group.epoch().as_u64(), member.index)
        };
        let protocol = MlsMessageIn::tls_deserialize_exact(msg)?.try_into_protocol_message()?;
        ensure!(!protocol.is_external(), "update proposal is external");
        if protocol.epoch().as_u64() != cur_epoch {
            return Ok(());
        }
        let now = now_s();
        let last_update_at = store::member_last_update_at(tx, tag, from)?;
        if last_update_at != 0
            && now >= last_update_at
            && now - last_update_at < admin_min_interval_s
        {
            return Ok(());
        }
        if store::has_pending_update(tx, tag, from, cur_epoch)? {
            return Ok(());
        }
        // Validate MLS decryption, signature, and LeafNode semantics inside a
        // dedicated rollback-only savepoint so OpenMLS's sender ratchet and
        // proposal store stay untouched until end-of-sync batch commit.
        run_rollback_savepoint(tx, "pcs_validate_update", || {
            let provider = Provider::new(tx);
            let mut group =
                MlsGroup::load(provider.storage(), &gid)?.ok_or_else(|| anyhow!("no MLS group"))?;
            let processed = group.process_message(&provider, protocol)?;
            let mls_sender = group
                .members()
                .find(|m| &m.credential == processed.credential())
                .and_then(|m| leaf_node_id(&m.credential, &m.signature_key));
            ensure!(
                mls_sender == Some(from),
                "update proposal MLS sender is not the publishing node"
            );
            let ProcessedMessageContent::ProposalMessage(p) = processed.into_content() else {
                bail!("update proposal envelope did not carry an MLS proposal");
            };
            let (Sender::Member(leaf_idx), Proposal::Update(u)) = (p.sender(), p.proposal()) else {
                bail!("update proposal envelope did not carry a member Update proposal");
            };
            ensure!(
                *leaf_idx == sender_leaf,
                "update proposal sender leaf does not match member"
            );
            validate_update_leaf(&group, *leaf_idx, from, u.leaf_node())
        })?;
        store::put_pending_update(tx, tag, from, cur_epoch, msg, now)?;
        Ok(())
    }

    /// Admin: commit all staged `pending_updates` across administered groups.
    /// Returns the number of groups that emitted a `CommitBundle`.
    fn commit_pending_updates(&mut self) -> Result<usize> {
        let tags = store::pending_update_tags(&self.conn)?;
        if tags.is_empty() {
            return Ok(0);
        }
        let now = now_s();
        let mut committed = 0;
        let tx = self.conn.transaction()?;
        for tag in tags {
            if Self::commit_pending_updates_for_group(&tx, &self.id, tag, now)? {
                committed += 1;
            }
        }
        tx.commit()?;
        Ok(committed)
    }

    /// Try to process and stage `batch` of `(src, msg)` into `group` and build
    /// a `CommitBundle` within `MAX_GROUP_PAYLOAD`. If `merge` is true, merges
    /// the pending commit; otherwise rolls back via the caller's savepoint.
    fn build_commit_bundle_in_tx(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        batch: &[(NodeId, Vec<u8>)],
        merge: bool,
    ) -> Result<Vec<u8>> {
        let gid = GroupId::from_slice(&tag.0);
        let provider = Provider::new(tx);
        let mut group =
            MlsGroup::load(provider.storage(), &gid)?.ok_or_else(|| anyhow!("no MLS group"))?;
        let admin_leaf = group.own_leaf_index();
        let mut raw_proposals = Vec::with_capacity(batch.len());
        let mut staged_refs: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (src, msg) in batch {
            let protocol = MlsMessageIn::tls_deserialize_exact(msg)?.try_into_protocol_message()?;
            ensure!(!protocol.is_external(), "staged update is external");
            ensure!(
                protocol.epoch() == group.epoch(),
                "staged update epoch mismatch"
            );
            let processed = group.process_message(&provider, protocol)?;
            let ProcessedMessageContent::ProposalMessage(p) = processed.into_content() else {
                bail!("staged update is not a proposal");
            };
            let (Sender::Member(leaf_idx), Proposal::Update(u)) = (p.sender(), p.proposal()) else {
                bail!("staged update is not a member Update proposal");
            };
            ensure!(
                *leaf_idx != admin_leaf,
                "admin leaf in staged member update"
            );
            validate_update_leaf(&group, *leaf_idx, *src, u.leaf_node())?;
            ensure!(
                staged_refs.insert(p.proposal_reference_ref().as_slice().to_vec()),
                "duplicate proposal reference in staged batch"
            );
            group.store_pending_proposal(provider.storage(), *p)?;
            raw_proposals.push(msg.clone());
        }
        // Only commit the exact proposals staged from `batch`; any stray rows
        // in OpenMLS's proposal_store must never slip into the CommitBundle
        // (which would cause receivers to reject `actual_refs != expected_refs`).
        let capabilities = leaf_capabilities(group.ciphersuite());
        let bundle = group
            .commit_builder()
            .force_self_update(true)
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_capabilities(capabilities)
                    .build(),
            )
            .load_psks(provider.storage())?
            .build(provider.rand(), provider.crypto(), &MlsSigner(id), |p| {
                staged_refs.contains(p.proposal_reference_ref().as_slice())
            })?
            .stage_commit(&provider)?;
        let commit = bundle.into_commit();
        let payload = Envelope {
            tag,
            body: Body::CommitBundle {
                proposals: raw_proposals,
                commit: mls_bytes(&commit)?,
            },
        }
        .encode()?;
        ensure!(
            payload.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
            "commit bundle exceeds {} bytes ({} B)",
            crate::daemon::MAX_GROUP_PAYLOAD,
            payload.len()
        );
        if merge {
            group.merge_pending_commit(&provider)?;
        }
        Ok(payload)
    }

    /// Admin: commit staged `pending_updates` for `tag`, isolating invalid rows
    /// and shrinking oversized batches so `sync()` never wedges (spec/mls.md §6).
    fn commit_pending_updates_for_group(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        now: u32,
    ) -> Result<bool> {
        let Some(conv) = store::conversation(tx, tag)? else {
            store::clear_pending_updates(tx, tag)?;
            return Ok(false);
        };
        if conv.closed || conv.out_of_sync || conv.admin != id.node_id() {
            store::clear_pending_updates(tx, tag)?;
            return Ok(false);
        }
        let gid = GroupId::from_slice(&tag.0);
        let (cur_epoch, active_nodes) = {
            let provider = Provider::new(tx);
            let Some(group) = MlsGroup::load(provider.storage(), &gid)? else {
                store::clear_pending_updates(tx, tag)?;
                return Ok(false);
            };
            if !group.is_active() {
                store::clear_pending_updates(tx, tag)?;
                return Ok(false);
            }
            let members: BTreeSet<NodeId> = group
                .members()
                .filter_map(|m| leaf_node_id(&m.credential, &m.signature_key))
                .collect();
            (group.epoch().as_u64(), members)
        };
        store::delete_stale_pending_updates(tx, tag, cur_epoch)?;
        let raw_candidates =
            store::pending_updates_for(tx, tag, cur_epoch, envelope::MAX_BUNDLED_PROPOSALS)?;
        let mut candidates = Vec::with_capacity(raw_candidates.len());
        for (src, msg) in raw_candidates {
            if src == id.node_id() || !active_nodes.contains(&src) {
                store::delete_pending_update(tx, tag, src)?;
            } else {
                candidates.push((src, msg));
            }
        }
        if candidates.is_empty() {
            return Ok(false);
        }

        // Fast path: try committing the entire candidate batch in one shot.
        let committed_batch: Vec<NodeId>;
        let payload: Vec<u8>;
        match run_named_savepoint(tx, "pcs_commit_fast", || {
            Self::build_commit_bundle_in_tx(tx, id, tag, &candidates, true)
        }) {
            Ok(p) => {
                committed_batch = candidates.iter().map(|(src, _)| *src).collect();
                payload = p;
            }
            Err(_) if candidates.len() == 1 => {
                // Single invalid or un-fittable row: evict so sync never wedges.
                store::delete_pending_update(tx, tag, candidates[0].0)?;
                return Ok(false);
            }
            Err(_) => {
                // Slow path: isolate invalid/poisoned rows and pack the maximal
                // valid subset that fits within MAX_GROUP_PAYLOAD.
                let mut accepted: Vec<(NodeId, Vec<u8>)> = Vec::new();
                for cand in candidates {
                    let mut trial = accepted.clone();
                    trial.push(cand.clone());
                    let fits = run_rollback_savepoint(tx, "pcs_probe_batch", || {
                        Self::build_commit_bundle_in_tx(tx, id, tag, &trial, false)
                    })
                    .is_ok();
                    if fits {
                        accepted.push(cand);
                    } else if accepted.is_empty() {
                        // Even solo this candidate fails: evict it permanently.
                        store::delete_pending_update(tx, tag, cand.0)?;
                    } else {
                        // Distinguish an individually invalid row from a batch
                        // size overflow / cross-member conflict.
                        let solo_ok = run_rollback_savepoint(tx, "pcs_probe_solo", || {
                            Self::build_commit_bundle_in_tx(
                                tx,
                                id,
                                tag,
                                std::slice::from_ref(&cand),
                                false,
                            )
                        })
                        .is_ok();
                        if !solo_ok {
                            store::delete_pending_update(tx, tag, cand.0)?;
                        }
                    }
                }
                if accepted.is_empty() {
                    return Ok(false);
                }
                payload = run_named_savepoint(tx, "pcs_commit_subset", || {
                    Self::build_commit_bundle_in_tx(tx, id, tag, &accepted, true)
                })?;
                committed_batch = accepted.into_iter().map(|(src, _)| src).collect();
            }
        }

        // Epoch advanced: cached OOB trees and all remaining old-epoch staged
        // updates are stale.
        tx.execute(
            "UPDATE members SET welcome_tree = NULL WHERE tag = ?1",
            params![&tag.0[..]],
        )?;
        for src in &committed_batch {
            store::set_member_last_update_at(tx, tag, *src, now)?;
        }
        store::clear_pending_updates(tx, tag)?;
        store::record_pcs_completed(tx, tag, now)?;
        Self::push(tx, &Action::SendGroup { tag, payload })?;
        Ok(true)
    }

    /// Admin: rotate the admin's own leaf key via a standard `Body::Commit`
    /// (type `3`, compatible with all peers) when no member updates are staged
    /// and at least one other member is in the group (spec/mls.md §6).
    fn admin_self_update_for_group(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        now: u32,
    ) -> Result<bool> {
        let gid = GroupId::from_slice(&tag.0);
        let payload = {
            let provider = Provider::new(tx);
            let Some(mut group) = MlsGroup::load(provider.storage(), &gid)? else {
                return Ok(false);
            };
            if !group.is_active() || group.members().count() <= 1 {
                return Ok(false);
            }
            let capabilities = leaf_capabilities(group.ciphersuite());
            let bundle = group
                .commit_builder()
                .consume_proposal_store(false)
                .force_self_update(true)
                .leaf_node_parameters(
                    LeafNodeParameters::builder()
                        .with_capabilities(capabilities)
                        .build(),
                )
                .load_psks(provider.storage())?
                .build(provider.rand(), provider.crypto(), &MlsSigner(id), |_| {
                    false
                })?
                .stage_commit(&provider)?;
            let commit = bundle.into_commit();
            let payload = Envelope {
                tag,
                body: Body::Commit {
                    msg: mls_bytes(&commit)?,
                },
            }
            .encode()?;
            ensure!(
                payload.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
                "admin self-update commit exceeds {} bytes ({} B)",
                crate::daemon::MAX_GROUP_PAYLOAD,
                payload.len()
            );
            group.merge_pending_commit(&provider)?;
            payload
        };
        tx.execute(
            "UPDATE members SET welcome_tree = NULL WHERE tag = ?1",
            params![&tag.0[..]],
        )?;
        store::clear_pending_updates(tx, tag)?;
        store::record_pcs_completed(tx, tag, now)?;
        Self::push(tx, &Action::SendGroup { tag, payload })?;
        Ok(true)
    }

    /// Periodic automatic PCS rotation and exponential auto-retry of stalled
    /// `UpdateProposal`s (spec/mls.md §6).
    fn maybe_auto_pcs(&mut self) -> Result<usize> {
        let me = self.id.node_id();
        let now = now_s();
        let base_interval = self.pcs_interval_s();
        let msg_threshold = self.pcs_msg_threshold();
        let retry_base = self.pcs_retry_base_s();
        let tx = self.conn.transaction()?;
        let convs = store::conversations(&tx)?;
        let mut actions = 0;
        for conv in convs {
            if conv.closed || conv.out_of_sync || conv.superseded_by.is_some() {
                continue;
            }
            let Some(pcs) = store::pcs_state(&tx, conv.tag)? else {
                continue;
            };
            let jittered = pcs_jittered_interval(conv.tag, me, base_interval);
            let time_due = now >= pcs.last_pcs_at && now - pcs.last_pcs_at >= jittered;
            let msg_due = pcs.msgs_since_pcs >= msg_threshold;
            let has_pending = pcs.pending_epoch.is_some()
                && pcs.pending_msg.is_some()
                && pcs.pending_queued.is_some();

            // Cheap SQL-only prefilter: avoid loading MLS group state on every
            // sync() when nothing is due and no pending self-update is ready to
            // retry.
            if conv.admin == me {
                if !time_due && !msg_due {
                    continue;
                }
            } else if has_pending {
                let sent_at = pcs.pending_sent_at.unwrap_or(0);
                let delay = if pcs.retry_count < PCS_MAX_AUTO_RETRIES {
                    retry_base.saturating_mul(1u32 << pcs.retry_count.min(16))
                } else {
                    // After the fast exponential retries (6h → 12h → 24h), fall
                    // back to periodic re-sends on the jittered PCS interval so
                    // an offline admin outage >42h never stalls PCS permanently.
                    jittered
                };
                if now < sent_at || now - sent_at < delay {
                    continue;
                }
            } else {
                if pcs.backoff_until != 0 && now < pcs.backoff_until {
                    continue;
                }
                if !time_due && !msg_due {
                    continue;
                }
            }

            let gid = GroupId::from_slice(&conv.tag.0);
            let group_info = {
                let provider = Provider::new(&tx);
                MlsGroup::load(provider.storage(), &gid)?
                    .filter(|g| g.is_active())
                    .map(|g| (g.epoch().as_u64(), g.members().count()))
            };
            let Some((cur_epoch, member_count)) = group_info else {
                continue;
            };
            if conv.admin == me {
                if member_count <= 1 {
                    continue;
                }
                if Self::admin_self_update_for_group(&tx, &self.id, conv.tag, now)? {
                    actions += 1;
                }
            } else {
                if store::join_state(&tx, conv.tag)?.as_deref() != Some("joined") {
                    continue;
                }
                if has_pending && pcs.pending_epoch == Some(cur_epoch) {
                    Self::propose_self_update_in_tx(&tx, &self.id, &conv, now, true)?;
                    actions += 1;
                    continue;
                }
                if pcs.backoff_until != 0 && now < pcs.backoff_until {
                    continue;
                }
                if time_due || msg_due {
                    Self::propose_self_update_in_tx(&tx, &self.id, &conv, now, false)?;
                    actions += 1;
                }
            }
        }
        tx.commit()?;
        Ok(actions)
    }

    /// Process an admin's atomic `CommitBundle` (member `Update` proposals +
    /// trailing `Commit`) in a single savepoint (spec/mls.md §3, §6, §7).
    fn on_commit_bundle(
        tx: &rusqlite::Connection,
        id: &I,
        tag: GroupTag,
        del: &AppDelivery,
        proposals: &[Vec<u8>],
        commit_bytes: &[u8],
    ) -> Result<()> {
        let conv = store::conversation(tx, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(!conv.closed, "conversation closed");
        ensure!(del.src == conv.admin, "commit bundle not from the admin");
        let provider = Provider::new(tx);
        let gid = GroupId::from_slice(&tag.0);
        let mut group =
            MlsGroup::load(provider.storage(), &gid)?.ok_or_else(|| anyhow!("no MLS group"))?;
        let commit_proto =
            MlsMessageIn::tls_deserialize_exact(commit_bytes)?.try_into_protocol_message()?;
        ensure!(
            !commit_proto.is_external(),
            "commit bundle commit is external"
        );
        let commit_epoch = commit_proto.epoch().as_u64();
        let ours = group.epoch().as_u64();

        // Check past-epoch ignore FIRST before touching any bundled proposals
        // (covers mailbox echoes of our own commit and post-join log replay).
        if commit_epoch < ours {
            return Ok(());
        }

        // Validate that every bundled proposal parses as a non-external
        // ProtocolMessage in the exact same epoch as the trailing Commit.
        let mut prop_protos = Vec::with_capacity(proposals.len());
        for p in proposals {
            conv.group_type.check_update_proposal_size(p)?;
            let pp = MlsMessageIn::tls_deserialize_exact(p)?.try_into_protocol_message()?;
            ensure!(!pp.is_external(), "bundled update proposal is external");
            ensure!(
                pp.epoch().as_u64() == commit_epoch,
                "bundled update proposal epoch does not match commit epoch"
            );
            prop_protos.push(pp);
        }

        if commit_epoch > ours {
            return Self::buffer_future_pending(
                tx,
                &conv,
                del,
                ours,
                commit_epoch,
                envelope::COMMIT_BUNDLE,
                &del.payload,
            );
        }

        let pcs = store::pcs_state(tx, tag)?;
        let own_leaf = group.own_leaf_index();
        let admin_leaf = group
            .members()
            .find(|m| leaf_node_id(&m.credential, &m.signature_key) == Some(conv.admin))
            .map(|m| m.index);
        let mut expected_refs: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut seen_senders: BTreeSet<LeafNodeIndex> = BTreeSet::new();
        let mut self_skips = 0usize;
        let mut own_new_enc_key_tls: Option<Vec<u8>> = None;

        for (prop_bytes, prop_proto) in proposals.iter().zip(prop_protos) {
            let processed = group.process_message(&provider, prop_proto)?;
            match processed.into_content() {
                ProcessedMessageContent::OwnPrivateMessage => {
                    ensure!(
                        self_skips == 0,
                        "duplicate own update proposal in commit bundle"
                    );
                    ensure!(
                        pcs.as_ref().and_then(|s| s.pending_epoch) == Some(ours)
                            && pcs.as_ref().and_then(|s| s.pending_msg.as_deref())
                                == Some(prop_bytes.as_slice()),
                        "unauthenticated own private message does not match saved pending update"
                    );
                    let queued_bytes = pcs
                        .as_ref()
                        .and_then(|s| s.pending_queued.as_deref())
                        .ok_or_else(|| {
                            anyhow!("missing local pending update proposal for own leaf")
                        })?;
                    let own_pending: QueuedProposal = serde_json::from_slice(queued_bytes)?;
                    ensure!(
                        own_pending.sender() == &Sender::Member(own_leaf),
                        "saved pending update proposal does not belong to own leaf"
                    );
                    let Proposal::Update(u) = own_pending.proposal() else {
                        bail!("saved pending proposal is not an Update");
                    };
                    ensure!(
                        seen_senders.insert(own_leaf),
                        "duplicate sender leaf in commit bundle"
                    );
                    let pref = own_pending.proposal_reference_ref().as_slice().to_vec();
                    ensure!(
                        expected_refs.insert(pref),
                        "duplicate proposal reference in commit bundle"
                    );
                    own_new_enc_key_tls =
                        Some(u.leaf_node().encryption_key().tls_serialize_detached()?);
                    group.store_pending_proposal(provider.storage(), own_pending)?;
                    self_skips = 1;
                }
                ProcessedMessageContent::ProposalMessage(p) => {
                    let (Sender::Member(leaf_idx), Proposal::Update(u)) =
                        (p.sender(), p.proposal())
                    else {
                        bail!("commit bundle contained a non-Update proposal");
                    };
                    ensure!(
                        Some(*leaf_idx) != admin_leaf,
                        "commit bundle contained an Update proposal from the admin leaf"
                    );
                    let member_node = group
                        .members()
                        .find(|m| m.index == *leaf_idx)
                        .and_then(|m| leaf_node_id(&m.credential, &m.signature_key))
                        .ok_or_else(|| anyhow!("bundled update sender leaf not in group"))?;
                    validate_update_leaf(&group, *leaf_idx, member_node, u.leaf_node())?;
                    ensure!(
                        seen_senders.insert(*leaf_idx),
                        "duplicate sender leaf in commit bundle"
                    );
                    let pref = p.proposal_reference_ref().as_slice().to_vec();
                    ensure!(
                        expected_refs.insert(pref),
                        "duplicate proposal reference in commit bundle"
                    );
                    group.store_pending_proposal(provider.storage(), *p)?;
                }
                other => bail!("unexpected bundled proposal content {other:?}"),
            }
        }

        let processed_commit = group.process_message(&provider, commit_proto)?;
        let commit_sender = group
            .members()
            .find(|m| &m.credential == processed_commit.credential())
            .and_then(|m| leaf_node_id(&m.credential, &m.signature_key));
        ensure!(
            commit_sender == Some(conv.admin),
            "commit bundle MLS sender is not the admin"
        );
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed_commit.into_content()
        else {
            bail!("commit bundle trailing message is not a Commit");
        };
        // Enforce Update-only invariant and exact ProposalRef set equality.
        ensure!(
            staged.queued_proposals().count() == proposals.len()
                && staged.update_proposals().count() == proposals.len(),
            "commit bundle must commit only its bundled Update proposals"
        );
        let actual_refs: BTreeSet<Vec<u8>> = staged
            .queued_proposals()
            .map(|p| p.proposal_reference_ref().as_slice().to_vec())
            .collect();
        ensure!(
            actual_refs == expected_refs,
            "commit bundle committed proposals do not match bundled ProposalRefs"
        );
        if self_skips == 1 {
            ensure!(
                staged
                    .update_proposals()
                    .any(|p| p.sender() == &Sender::Member(own_leaf)),
                "commit bundle skipped own proposal but did not commit own leaf update"
            );
        }
        let up_leaf = staged
            .update_path_leaf_node()
            .ok_or_else(|| anyhow!("commit bundle missing admin update path"))?;
        conv.group_type.check_leaf_size(up_leaf)?;
        ensure!(
            leaf_node_id(up_leaf.credential(), up_leaf.signature_key().as_slice()).is_some(),
            "commit bundle admin update path leaf credential doesn't match its key"
        );
        for p in staged.update_proposals() {
            let leaf = p.update_proposal().leaf_node();
            ensure!(
                leaf_node_id(leaf.credential(), leaf.signature_key().as_slice()).is_some(),
                "a commit leaf's credential doesn't match its key"
            );
        }

        cleanup_uncommitted_own_leaves(&provider, &gid, own_new_enc_key_tls.as_deref())?;
        group.merge_staged_commit(&provider, *staged)?;
        store::set_out_of_sync(tx, tag, false)?;
        let now = now_s();
        if self_skips == 1 {
            store::record_pcs_completed(tx, tag, now)?;
            Self::purge_update_proposal_actions(tx, tag)?;
        } else if pcs.as_ref().and_then(|s| s.pending_epoch) == Some(ours) {
            let backoff = now.saturating_add(pcs_crossed_backoff(
                tag,
                id.node_id(),
                group.epoch().as_u64(),
            ));
            store::clear_pcs_pending(tx, tag, Some(backoff))?;
            Self::purge_update_proposal_actions(tx, tag)?;
        } else if pcs.as_ref().and_then(|s| s.pending_epoch).is_some() {
            store::clear_pcs_pending(tx, tag, None)?;
            Self::purge_update_proposal_actions(tx, tag)?;
        }
        if store::join_state(tx, tag)?.as_deref() == Some("leaving") {
            drop(group);
            Self::propose_leaving(tx, id, tag)?;
        }
        Ok(())
    }

    /// Send `text` to conversation `tag`.
    pub fn send(&mut self, tag: GroupTag, text: &str, d: &mut impl Daemon) -> Result<()> {
        ensure!(
            text.len() <= MAX_TEXT_BYTES,
            "message too long ({} bytes; maximum is {MAX_TEXT_BYTES} bytes)",
            text.len()
        );
        self.drain(d)?;
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(!conv.closed, "conversation closed");
        ensure!(
            store::join_state(&self.conn, tag)?.as_deref() != Some("leaving"),
            "leaving this conversation"
        );
        let me = self.id.node_id();
        // The message id, on the wire and in history (spec/mls.md §4).
        let id: [u8; 8] = random();
        let tx = self.conn.transaction()?;
        let op = Self::push_text(&tx, &self.id, tag, id, text)?;
        tx.execute(
            "INSERT INTO history (tag, src, msg_id, text, at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&tag.0[..], &me.0[..], &id[..], text.as_bytes(), now_s()],
        )?;
        // Where no ack applies, it is sent and that's all (spec/mls.md §4).
        let state = if Self::ack_applies(&tx, &conv)? {
            Delivery::Pending
        } else {
            Delivery::Sent
        };
        tx.execute(
            "INSERT INTO outgoing (tag, msg_id, attempts, op_id, state) VALUES (?1, ?2, 1, ?3, ?4)",
            params![&tag.0[..], &id[..], &op[..], state.as_str()],
        )?;
        store::bump_msgs_since_pcs(&tx, tag)?;
        tx.commit()?;
        self.point("chat_send_after_commit")?;
        self.drain(d)?;
        Ok(())
    }

    /// Publish an already-uploaded attachment descriptor to conversation `tag`
    /// (spec/media.md §1, §3). Refuses conversations without a mailbox.
    pub fn send_attachment(
        &mut self,
        tag: GroupTag,
        attachment: &AttachmentDescriptor,
        d: &mut impl Daemon,
    ) -> Result<[u8; 8]> {
        attachment.validate()?;
        self.drain(d)?;
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(!conv.closed, "conversation closed");
        ensure!(
            store::join_state(&self.conn, tag)?.as_deref() != Some("leaving"),
            "leaving this conversation"
        );
        ensure!(
            !conv.mailboxes.is_empty(),
            "attachments require a conversation with a mailbox"
        );
        let me = self.id.node_id();
        let id: [u8; 8] = random();
        let tx = self.conn.transaction()?;
        let op = Self::push_attachment(&tx, &self.id, tag, id, attachment)?;
        let raw = attachment.encode_body();
        tx.execute(
            "INSERT INTO history (tag, src, msg_id, text, attachment, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &tag.0[..],
                &me.0[..],
                &id[..],
                attachment.caption.as_bytes(),
                &raw,
                now_s()
            ],
        )?;
        let state = if Self::ack_applies(&tx, &conv)? {
            Delivery::Pending
        } else {
            Delivery::Sent
        };
        tx.execute(
            "INSERT INTO outgoing (tag, msg_id, attempts, op_id, state) VALUES (?1, ?2, 1, ?3, ?4)",
            params![&tag.0[..], &id[..], &op[..], state.as_str()],
        )?;
        store::bump_msgs_since_pcs(&tx, tag)?;
        tx.commit()?;
        self.point("chat_send_after_commit")?;
        self.drain(d)?;
        Ok(id)
    }

    /// Set, replace, or remove (`emoji == ""`) this device's emoji reaction on
    /// message `(target_src, target_msg_id)` in conversation `tag`
    /// (spec/mls.md §4). Returns `false` as a no-op if the stored reaction
    /// already matches `emoji`.
    pub fn react(
        &mut self,
        tag: GroupTag,
        target_src: NodeId,
        target_msg_id: [u8; 8],
        emoji: &str,
        d: &mut impl Daemon,
    ) -> Result<bool> {
        validate_reaction_emoji(emoji)?;
        self.drain(d)?;
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(!conv.closed, "conversation closed");
        ensure!(
            store::join_state(&self.conn, tag)?.as_deref() != Some("leaving"),
            "leaving this conversation"
        );
        let target_exists: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM history WHERE tag = ?1 AND src = ?2 AND msg_id = ?3)",
            params![&tag.0[..], &target_src.0[..], &target_msg_id[..]],
            |r| r.get(0),
        )?;
        ensure!(target_exists, "no such message in conversation");
        let me = self.id.node_id();
        let tx = self.conn.transaction()?;
        let existing = store::own_reaction(&tx, tag, target_src, target_msg_id, me)?;
        let current_emoji = existing.as_ref().map(|(_, e)| e.as_str()).unwrap_or("");
        if current_emoji == emoji {
            return Ok(false);
        }
        let version = match existing {
            Some((prev, _)) => prev
                .checked_add(1)
                .ok_or_else(|| anyhow!("reaction version limit reached"))?,
            None => 1,
        };
        let payload = ReactionPayload {
            target_src,
            target_msg_id,
            version,
            emoji: emoji.to_owned(),
        };
        Self::push_reaction(&tx, &self.id, tag, &payload)?;
        store::put_reaction(
            &tx,
            tag,
            target_src,
            target_msg_id,
            me,
            version,
            emoji,
            now_s(),
        )?;
        store::bump_msgs_since_pcs(&tx, tag)?;
        tx.commit()?;
        self.drain(d)?;
        Ok(true)
    }

    /// This device's display name, if set (spec/mls.md §4).
    pub fn own_name(&self) -> Result<Option<String>> {
        Ok(store::own_name(&self.conn)?.map(|(n, _)| n))
    }

    /// Seed this device's display name at version 1 if `meta` has none yet
    /// (first start, or upgrading from chat.db v10). Does not broadcast;
    /// returns the active display name.
    pub fn seed_name(&mut self, raw: &str) -> Result<String> {
        if let Some((existing, _)) = store::own_name(&self.conn)? {
            return Ok(existing);
        }
        let clean = clean_name(raw)?;
        let tx = self.conn.transaction()?;
        store::set_own_name(&tx, &clean, 1)?;
        tx.commit()?;
        Ok(clean)
    }

    /// Set or change this device's display name, raise its version counter,
    /// and send a `Name` message to every active, non-leaving conversation
    /// (spec/mls.md §4). Returns the trimmed name.
    pub fn set_name(&mut self, raw: &str, d: &mut impl Daemon) -> Result<String> {
        let clean = clean_name(raw)?;
        self.drain(d)?;
        let tx = self.conn.transaction()?;
        let counter = match store::own_name(&tx)? {
            None => 1,
            Some((_, c)) => c
                .checked_add(1)
                .ok_or_else(|| anyhow!("name version counter overflow"))?,
        };
        store::set_own_name(&tx, &clean, counter)?;
        for conv in store::conversations(&tx)? {
            Self::push_name(&tx, &self.id, conv.tag)?;
        }
        tx.commit()?;
        self.drain(d)?;
        Ok(clean)
    }

    /// Every received member display name, ordered by node id (spec/mls.md §4).
    pub fn names(&self) -> Result<Vec<(NodeId, String)>> {
        store::names(&self.conn)
    }

    /// Remove `node` from conversation `tag` (admin): the MLS removal and
    /// the network revocation commit together and are then carried out.
    pub fn remove(&mut self, tag: GroupTag, node: NodeId, d: &mut impl Daemon) -> Result<()> {
        self.drain(d)?;
        let conv =
            store::conversation(&self.conn, tag)?.ok_or_else(|| anyhow!("no such conversation"))?;
        ensure!(conv.admin == self.id.node_id(), "only the admin can remove");
        ensure!(!conv.closed, "conversation closed");
        let tx = self.conn.transaction()?;
        Self::remove_member(&tx, &self.id, &conv, node)?;
        tx.commit()?;
        self.point("chat_remove_after_commit")?;
        self.drain(d)?;
        Ok(())
    }

    /// The admin's removal of `node`, inside `tx`: the MLS commit and the
    /// revocation of both rights, one decision (spec/mls.md §6).
    fn remove_member(
        tx: &rusqlite::Connection,
        id: &I,
        conv: &Conversation,
        node: NodeId,
    ) -> Result<()> {
        let tag = conv.tag;
        let version =
            store::member_version(tx, tag, node)?.ok_or_else(|| anyhow!("not a member"))?;
        store::require_revocation_room(tx, tag, [node])?;
        let commit_env = {
            let provider = Provider::new(tx);
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))?
                .ok_or_else(|| anyhow!("no MLS group"))?;
            let leaf = group
                .members()
                .find(|m| leaf_node_id(&m.credential, &m.signature_key) == Some(node))
                .ok_or_else(|| anyhow!("not a member"))?
                .index;
            let (commit, _welcome, _gi) =
                group.remove_members(&provider, &MlsSigner(id), &[leaf])?;
            let commit_env = Envelope {
                tag,
                body: Body::Commit {
                    msg: mls_bytes(&commit)?,
                },
            }
            .encode()?;
            ensure!(
                commit_env.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
                "remove commit exceeds {} bytes ({} B)",
                crate::daemon::MAX_GROUP_PAYLOAD,
                commit_env.len()
            );
            group.merge_pending_commit(&provider)?;
            commit_env
        };
        Self::purge_bootstrap_actions(tx, tag, Some(node), false)?;
        Self::push(
            tx,
            &Action::SendGroup {
                tag,
                payload: commit_env,
            },
        )?;
        Self::push(
            tx,
            &Action::Revoke {
                tag,
                nonce: conv.nonce,
                subject: node,
                rights: vec![Right::Subscribe, Right::Publish],
                version,
            },
        )?;
        // Epoch advanced: earlier epochs' cached encrypted trees are stale.
        tx.execute(
            "UPDATE members SET welcome_tree = NULL WHERE tag = ?1",
            params![&tag.0[..]],
        )?;
        tx.execute(
            "UPDATE members SET removed = 1, welcome = NULL, welcome_tree = NULL
             WHERE tag = ?1 AND node = ?2",
            params![&tag.0[..], &node.0[..]],
        )?;
        store::mark_member_offer_roster_used(tx, tag, node)?;
        store::clear_pending_updates(tx, tag)?;
        Self::purge_migrate_offer_actions(tx, None, Some(tag), Some(node))?;
        Ok(())
    }

    pub fn history(&self, tag: GroupTag) -> Result<Vec<Line>> {
        let mut reactions = store::reactions_for_tag(&self.conn, tag)?;
        let mut st = self
            .conn
            .prepare(&format!("{LINE_SELECT} WHERE h.tag = ?2 ORDER BY h.seq"))?;
        let rows = st.query_map(params![&self.id.node_id().0[..], &tag.0[..]], line_row)?;
        rows.map(|r| {
            let (_, mut l) = line(r?)?;
            if let Some(rs) = reactions.remove(&(l.src, l.id)) {
                l.reactions = rs;
            }
            Ok(l)
        })
        .collect()
    }

    /// Chronological history for `tag` stitched across any locally superseded
    /// `replaces_tag` ancestors, with a [`StitchedLine::Moved`] divider at
    /// each transition (spec/mls.md §5).
    pub fn stitched_history(&self, tag: GroupTag) -> Result<Vec<StitchedLine>> {
        let chain = store::tag_chain(&self.conn, tag)?;
        let mut out = Vec::new();
        for (i, conv) in chain.iter().enumerate() {
            if i > 0 {
                out.push(StitchedLine::Moved {
                    old_tag: chain[i - 1].tag,
                    new_tag: conv.tag,
                    new_admin: conv.admin,
                    at: conv.rehomed_at.unwrap_or(0),
                });
            }
            for line in self.history(conv.tag)? {
                out.push(StitchedLine::Message {
                    origin_tag: conv.tag,
                    line,
                });
            }
        }
        Ok(out)
    }

    /// Return the authenticated attachment on this exact local history row.
    pub fn attachment(
        &self,
        tag: GroupTag,
        sender: NodeId,
        message_id: [u8; 8],
    ) -> Result<Option<AttachmentDescriptor>> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT attachment FROM history WHERE tag = ?1 AND src = ?2 AND msg_id = ?3
                 AND attachment IS NOT NULL",
                params![&tag.0[..], &sender.0[..], &message_id[..]],
                |r| r.get(0),
            )
            .optional()?;
        match bytes {
            Some(raw) => AttachmentDescriptor::decode_body(&raw),
            None => Ok(None),
        }
    }

    /// Mark every line of `tag` so far as seen: its
    /// [`unread`](ConvStatus::unread) count drops to 0 until another
    /// member's next message. Returns whether the mark moved (false when
    /// nothing came since the last call).
    pub fn mark_read(&mut self, tag: GroupTag) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE conversations SET read_seq = (SELECT MAX(seq) FROM history WHERE tag = ?1)
             WHERE tag = ?1 AND (SELECT MAX(seq) FROM history WHERE tag = ?1) > read_seq",
            params![&tag.0[..]],
        )?;
        if n == 0 && store::conversation(&self.conn, tag)?.is_none() {
            bail!("no such conversation");
        }
        Ok(n > 0)
    }

    /// Remove a message from this device's local history. For own messages,
    /// also drops any `outgoing` tracking and any unsent action still queued
    /// in `actions`. Records a tombstone in `deleted_messages` so an
    /// in-flight retry of the same `(src, msg_id)` cannot resurrect it.
    /// Returns whether a history row was removed.
    pub fn delete_message(&mut self, tag: GroupTag, src: NodeId, msg_id: [u8; 8]) -> Result<bool> {
        let tx = self.conn.transaction()?;
        if store::conversation(&tx, tag)?.is_none() {
            bail!("no such conversation");
        }
        let n = tx.execute(
            "DELETE FROM history WHERE tag = ?1 AND src = ?2 AND msg_id = ?3",
            params![&tag.0[..], &src.0[..], &msg_id[..]],
        )?;
        if n > 0 {
            store::mark_deleted(&tx, tag, src, msg_id)?;
            tx.execute(
                "DELETE FROM reactions
                 WHERE tag = ?1 AND target_src = ?2 AND target_msg_id = ?3",
                params![&tag.0[..], &src.0[..], &msg_id[..]],
            )?;
        }
        if src == self.id.node_id() {
            let op_id: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT op_id FROM outgoing WHERE tag = ?1 AND msg_id = ?2",
                    params![&tag.0[..], &msg_id[..]],
                    |r| r.get(0),
                )
                .optional()?;
            tx.execute(
                "DELETE FROM outgoing WHERE tag = ?1 AND msg_id = ?2",
                params![&tag.0[..], &msg_id[..]],
            )?;
            if let Some(op_id) = op_id {
                tx.execute("DELETE FROM actions WHERE op_id = ?1", params![op_id])?;
            }
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Each conversation's latest line, by conversation, in one query; a
    /// conversation with no history has none.
    pub fn last_lines(&self) -> Result<BTreeMap<GroupTag, Line>> {
        let mut st = self.conn.prepare(&format!(
            "{LINE_SELECT} WHERE h.seq IN (SELECT MAX(seq) FROM history GROUP BY tag)"
        ))?;
        let rows = st.query_map(params![&self.id.node_id().0[..]], line_row)?;
        rows.map(|r| line(r?)).collect()
    }

    /// When the next [`sync`](Self::sync) has timed work, apart from new
    /// deliveries: `Some(0)` while actions the node refused are held
    /// (they are offered again each pass), else the seconds until the
    /// earliest unacked `Text` deadline, or `None` with neither.
    pub fn due_in(&self) -> Result<Option<u32>> {
        if self.outstanding()? > 0 {
            return Ok(Some(0));
        }
        let deadline: Option<u32> = self.conn.query_row(
            "SELECT MIN(deadline) FROM outgoing WHERE state = 'pending'",
            [],
            |r| r.get(0),
        )?;
        let unsub_deadline: Option<u32> = self.conn.query_row(
            "SELECT MIN(unsub_after) FROM conversations WHERE unsub_after IS NOT NULL",
            [],
            |r| r.get(0),
        )?;
        let earliest = match (deadline, unsub_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Ok(earliest.map(|d| d.saturating_sub(now_s())))
    }

    pub fn status(&self) -> Result<Vec<ConvStatus>> {
        let provider = Provider::new(&self.conn);
        store::conversations(&self.conn)?
            .into_iter()
            .map(|c| {
                let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.tag.0))?;
                // Every leaf is bound: a Welcome or a commit with one that
                // isn't is refused. One that isn't is an error, never a
                // member left off the roster.
                let (epoch, roster) = match &group {
                    Some(g) => (
                        g.epoch().as_u64(),
                        g.members()
                            .map(|m| leaf_node_id(&m.credential, &m.signature_key))
                            .collect::<Option<Vec<_>>>()
                            .ok_or_else(|| anyhow!("a leaf not bound to its node"))?,
                    ),
                    // Not joined yet, or closed (its MLS state deleted).
                    None => (0, Vec::new()),
                };
                let pending: i64 = self.conn.query_row(
                    "SELECT count(*) FROM pending WHERE tag = ?1",
                    params![&c.tag.0[..]],
                    |r| r.get(0),
                )?;
                let count = |state: Delivery| -> Result<usize> {
                    Ok(self.conn.query_row(
                        "SELECT count(*) FROM outgoing WHERE tag = ?1 AND state = ?2",
                        params![&c.tag.0[..], state.as_str()],
                        |r| r.get::<_, i64>(0),
                    )? as usize)
                };
                let unread: i64 = self.conn.query_row(
                    "SELECT count(*) FROM history WHERE tag = ?1 AND src != ?2
                       AND seq > (SELECT read_seq FROM conversations WHERE tag = ?1)",
                    params![&c.tag.0[..], &self.id.node_id().0[..]],
                    |r| r.get(0),
                )?;
                let member_last_active = {
                    let mut st = self
                        .conn
                        .prepare("SELECT src, MAX(at) FROM history WHERE tag = ?1 GROUP BY src")?;
                    let rows: Vec<(Vec<u8>, u32)> = st
                        .query_map(params![&c.tag.0[..]], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<rusqlite::Result<_>>()?;
                    rows.into_iter()
                        .map(|(src, at)| Ok((NodeId(src.as_slice().try_into()?), at)))
                        .collect::<Result<BTreeMap<_, _>>>()?
                };
                let member_welcome_epoch = {
                    let mut st = self.conn.prepare(
                        "SELECT node, welcome_epoch FROM members
                         WHERE tag = ?1 AND removed = 0 AND welcome_epoch IS NOT NULL",
                    )?;
                    let rows: Vec<(Vec<u8>, i64)> = st
                        .query_map(params![&c.tag.0[..]], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<rusqlite::Result<_>>()?;
                    rows.into_iter()
                        .map(|(node, ep)| {
                            Ok((NodeId(node.as_slice().try_into()?), u64::try_from(ep)?))
                        })
                        .collect::<Result<BTreeMap<_, _>>>()?
                };
                let join_state = store::join_state(&self.conn, c.tag)?;
                let pending_migrations = store::pending_migrations(&self.conn, c.tag, c.admin)?;
                let pending_rehome_members = if c.admin == self.id.node_id() && !c.closed {
                    store::pending_rehome_members(&self.conn, c.tag, now_s())?
                } else {
                    Vec::new()
                };
                let pcs = store::pcs_state(&self.conn, c.tag)?;
                let last_pcs_at = pcs.as_ref().map_or(0, |s| s.last_pcs_at);
                let pcs_pending = !c.closed
                    && group.is_some()
                    && pcs.as_ref().is_some_and(|s| {
                        s.pending_epoch == Some(epoch)
                            && s.pending_msg.is_some()
                            && s.pending_queued.is_some()
                    });
                let (unconfirmed_mailboxes, full_refused_mailboxes) =
                    if c.admin == self.id.node_id() && !c.closed {
                        (
                            store::unconfirmed_mailboxes(&self.conn, c.tag, &c.mailboxes)?,
                            store::full_refused_mailboxes(&self.conn, c.tag)?,
                        )
                    } else {
                        (Vec::new(), Vec::new())
                    };
                Ok(ConvStatus {
                    unread: unread as usize,
                    unacked: count(Delivery::Pending)?,
                    not_delivered: count(Delivery::NotDelivered)?,
                    tag: c.tag,
                    group_type: c.group_type,
                    name: c.name,
                    avatar: c.avatar,
                    admin: c.admin,
                    mailboxes: c.mailboxes,
                    mailboxes_version: c.mailboxes_version,
                    unconfirmed_mailboxes,
                    full_refused_mailboxes,
                    epoch,
                    roster,
                    member_last_active,
                    member_welcome_epoch,
                    closed: c.closed,
                    pending: pending as usize,
                    out_of_sync: c.out_of_sync,
                    rejoining: join_state.as_deref() == Some("rejoining"),
                    leaving: join_state.as_deref() == Some("leaving"),
                    replaces_tag: c.replaces_tag,
                    superseded_by: c.superseded_by,
                    rehomed_at: c.rehomed_at,
                    pending_migrations,
                    pending_rehome_members,
                    last_pcs_at,
                    pcs_pending,
                })
            })
            .collect()
    }

    /// Conversations asked to join or rejoin and still waiting for a Welcome,
    /// oldest request first.
    pub fn waiting_joins(&self) -> Result<Vec<WaitingJoin>> {
        store::waiting_joins(&self.conn)
    }

    /// Outstanding (not yet executed) actions.
    pub fn outstanding(&self) -> Result<usize> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM actions", [], |r| r.get::<_, i64>(0))?
            as usize)
    }

    /// The errors of actions the daemon refused, still waiting to go out
    /// (each is tried again on every [`Chat::drain`]), oldest first.
    pub fn held(&self) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT error FROM actions WHERE error IS NOT NULL ORDER BY seq")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Unprocessable deliveries and permanently refused revocations, with reasons.
    pub fn dropped(&self) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT reason FROM dropped ORDER BY rowid")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Keep history and member rejoin proofs. A backup cannot establish the
    /// current audience of a group, so no MLS keys or admission records travel.
    #[cfg(feature = "backup")]
    fn sanitize_snapshot(tx: &rusqlite::Transaction<'_>, me: NodeId) -> Result<()> {
        for table in [
            "openmls_group_data",
            "openmls_epoch_keys_pairs",
            "openmls_own_leaf_nodes",
            "openmls_proposals",
            "openmls_encryption_keys",
            "openmls_key_packages",
            "openmls_psks",
            "openmls_signature_keys",
            "vc_emulation_group_secrets",
            "vc_emulation_bindings",
            "vc_operation_trees",
            "vc_retained_key_package_material",
            "registered_vc_emulation_epochs",
            "offers",
            "group_mailboxes",
            "offer_roster",
            "members",
            "actions",
            "pending",
            "pending_ack",
            "dropped",
            "welcome_staging",
            "tree_chunks",
            "pending_updates",
        ] {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        tx.execute(
            "UPDATE conversations
             SET unsub_after = NULL, migrate_net_id = NULL, migrate_op_id = NULL,
                 msgs_since_pcs = 0, pcs_pending_epoch = NULL, pcs_pending_msg = NULL,
                 pcs_pending_queued = NULL, pcs_pending_sent_at = NULL,
                 pcs_retry_count = 0, pcs_backoff_until = 0",
            [],
        )?;
        tx.execute(
            "UPDATE conversations SET closed = 1, out_of_sync = 0 WHERE admin = ?1",
            params![&me.0[..]],
        )?;
        // Discard migration notices for admin-owned, closed/superseded, or
        // orphaned groups, while preserving pending move notices for active
        // member groups so a restored member can still follow a moved group
        // (spec/backup.md §4).
        tx.execute(
            "DELETE FROM migrations
             WHERE old_tag IN (
                 SELECT tag FROM conversations
                 WHERE admin = ?1 OR closed = 1 OR superseded_by IS NOT NULL
             )
                OR old_tag NOT IN (SELECT tag FROM conversations)",
            params![&me.0[..]],
        )?;
        tx.execute(
            "DELETE FROM joins
             WHERE tag IN (SELECT tag FROM conversations WHERE admin = ?1)
                OR tag NOT IN (SELECT tag FROM conversations)",
            params![&me.0[..]],
        )?;
        tx.execute(
            "DELETE FROM reactions
             WHERE tag NOT IN (SELECT tag FROM conversations)",
            [],
        )?;
        tx.execute(
            "UPDATE outgoing SET state = 'not_delivered', deadline = NULL, net_id = NULL
             WHERE state = 'pending'",
            [],
        )?;
        Ok(())
    }

    /// Validate an untrusted imported `chat.db` image on disk before running
    /// migrations or recovery (spec/backup.md §5):
    /// - verifies the 16-byte SQLite header;
    /// - enables `SQLITE_DBCONFIG_DEFENSIVE` and `PRAGMA trusted_schema = OFF`;
    /// - runs `PRAGMA quick_check`;
    /// - refuses any `TRIGGER`, `VIEW`, or virtual table in `sqlite_master`;
    /// - verifies `meta.schema` matches `expected_schema`;
    /// - clears ephemeral actions, pending messages, daemon acknowledgments and diagnostics.
    #[cfg(feature = "backup")]
    pub fn validate_imported_db(path: &Path, expected_schema: u32) -> Result<()> {
        use std::io::Read as _;
        let mut header = [0u8; 16];
        let mut f = std::fs::File::open(path)
            .with_context(|| format!("opening imported chat.db {}", path.display()))?;
        f.read_exact(&mut header)
            .context("imported chat.db is shorter than a SQLite header")?;
        ensure!(
            &header == b"SQLite format 3\0",
            "imported chat.db is not a valid SQLite 3 database"
        );
        drop(f);

        let conn = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Self::validate_imported_conn(&conn, expected_schema)
    }

    /// Deserialize and validate an untrusted imported `chat.db` image purely in
    /// memory (`sqlite3_deserialize`) so plaintext chat history never touches
    /// disk during encrypted vault restores (spec/backup.md §5, spec/vault.md §6).
    #[cfg(feature = "backup")]
    pub fn validate_imported_bytes(
        bytes: &[u8],
        expected_schema: u32,
    ) -> Result<rusqlite::Connection> {
        let conn = deserialize_db_in_memory(bytes)?;
        Self::validate_imported_conn(&conn, expected_schema)?;
        Ok(conn)
    }

    #[cfg(feature = "backup")]
    fn validate_imported_conn(conn: &rusqlite::Connection, expected_schema: u32) -> Result<()> {
        crate::store::harden_untrusted_sqlite(conn)?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;

        // Inspect `sqlite_master` *before* `PRAGMA quick_check` or any DML.
        // Only tables and indexes may exist, and none may make SQLite
        // evaluate a function call the backup chose: no virtual table,
        // generated column, default with a call, expression or partial
        // index, and no `CHECK` beyond the two plain forms (spec/vault.md §6).
        {
            let mut st =
                conn.prepare("SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master")?;
            let rows: Vec<(String, String, String, i64, Option<String>)> = st
                .query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut bad = Vec::new();
            let mut tables = Vec::new();
            let mut indexes_of = Vec::new();
            for (kind, name, tbl_name, rootpage, sql) in rows {
                match kind.as_str() {
                    // Checked through its table, below.
                    "index" => indexes_of.push((name, tbl_name)),
                    "table"
                        if rootpage != 0
                            && sql.as_deref().is_some_and(|s| {
                                !sql_is_virtual_table(s) && sql_checks_are_simple(s)
                            }) =>
                    {
                        tables.push(name)
                    }
                    _ => bad.push((kind, name)),
                }
            }
            // An index is checked through its table, so it must be on one
            // of these: one on `sqlite_master` itself has no row to hang from.
            for (name, tbl_name) in indexes_of {
                if !tables.contains(&tbl_name) {
                    bad.push(("index".into(), name));
                }
            }
            // SQLite's own account of each table. A default with a `(` holds
            // a function call; index column -2 is an expression. `main`, or
            // a table named as the temp schema's own would be looked up there.
            let mut columns = conn.prepare(
                "SELECT count(*) FROM pragma_table_xinfo(?1, 'main')
                 WHERE hidden != 0 OR instr(dflt_value, '(') > 0",
            )?;
            let mut indexes = conn.prepare(
                "SELECT l.name FROM pragma_index_list(?1, 'main') AS l
                 WHERE l.partial != 0 OR EXISTS
                   (SELECT 1 FROM pragma_index_xinfo(l.name, 'main') AS x WHERE x.cid = -2)",
            )?;
            for table in tables {
                for index in indexes.query_map([&table], |r| r.get::<_, String>(0))? {
                    bad.push(("index".into(), index?));
                }
                if columns.query_row([&table], |r| r.get::<_, i64>(0))? != 0 {
                    bad.push(("table".into(), table));
                }
            }
            ensure!(
                bad.is_empty(),
                "imported chat.db contains forbidden SQLite objects: {bad:?}"
            );
        }

        // Integrity check.
        {
            let mut st = conn.prepare("PRAGMA quick_check")?;
            let results: Vec<String> = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            ensure!(
                results.len() == 1 && results[0] == "ok",
                "imported chat.db failed SQLite integrity check: {results:?}"
            );
        }

        // Verify meta.schema matches the CBOR header.
        let db_schema: String = conn
            .query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))
            .context("imported chat.db missing meta.schema")?;
        let parsed: u32 = db_schema
            .parse()
            .with_context(|| format!("invalid meta.schema {db_schema:?} in imported chat.db"))?;
        ensure!(
            parsed == expected_schema,
            "imported chat.db meta.schema {parsed} does not match backup schema {expected_schema}"
        );

        // On schema >= 22, validate stored `conversations.mailboxes` (<= 8,
        // distinct, non-admin) so a crafted v22 backup cannot bypass the 21->22
        // normalization step and poison Subscribe/Welcome/GroupMailboxes.
        if expected_schema >= 22 {
            let has_convs: i64 = conn.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'conversations'",
                [],
                |r| r.get(0),
            )?;
            if has_convs > 0 {
                let mut st = conn.prepare("SELECT admin, mailboxes FROM conversations")?;
                let rows: Vec<(Vec<u8>, Vec<u8>)> = st
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                for (admin_bytes, raw_mbs) in rows {
                    let admin = NodeId(
                        admin_bytes
                            .as_slice()
                            .try_into()
                            .context("invalid conversation admin id in imported chat.db")?,
                    );
                    let mbs = crate::store::roots_of(&raw_mbs)
                        .context("invalid conversations.mailboxes in imported chat.db")?;
                    crate::app::check_mailboxes(&mbs, admin)
                        .context("invalid conversations.mailboxes in imported chat.db")?;
                }
            }
        }
        // A type this build doesn't know would make every conversation list fail.
        if expected_schema >= 25 {
            for table in ["conversations", "migrations"] {
                let mut st = conn.prepare(&format!("SELECT group_type FROM {table}"))?;
                for group_type in st.query_map([], |r| r.get::<_, u8>(0))? {
                    GroupType::from_byte(group_type?).with_context(|| {
                        format!("invalid {table}.group_type in imported chat.db")
                    })?;
                }
            }
        }

        // Defensively clear ephemeral queues before opening/migrating.
        for table in [
            "actions",
            "pending",
            "pending_ack",
            "dropped",
            "welcome_staging",
            "tree_chunks",
            "pending_updates",
        ] {
            let exists: i64 = conn.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![table],
                |r| r.get(0),
            )?;
            if exists > 0 {
                conn.execute(&format!("DELETE FROM {table}"), [])?;
            }
        }
        // Defensively clear ephemeral member PCS pending state on import
        // (schema >= 20; OpenMLS private keys are never restored from backup).
        let has_pcs_pending: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('conversations') WHERE name = 'pcs_pending_epoch')",
            [],
            |r| r.get(0),
        )?;
        if has_pcs_pending {
            let has_pcs_queued: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM pragma_table_info('conversations') WHERE name = 'pcs_pending_queued')",
                [],
                |r| r.get(0),
            )?;
            if has_pcs_queued {
                conn.execute(
                    "UPDATE conversations
                     SET msgs_since_pcs = 0, pcs_pending_epoch = NULL, pcs_pending_msg = NULL,
                         pcs_pending_queued = NULL, pcs_pending_sent_at = NULL,
                         pcs_retry_count = 0, pcs_backoff_until = 0",
                    [],
                )?;
            } else {
                conn.execute(
                    "UPDATE conversations
                     SET msgs_since_pcs = 0, pcs_pending_epoch = NULL, pcs_pending_msg = NULL,
                         pcs_pending_sent_at = NULL, pcs_retry_count = 0, pcs_backoff_until = 0",
                    [],
                )?;
            }
        }
        let has_outgoing: i64 = conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'outgoing'",
            [],
            |r| r.get(0),
        )?;
        if has_outgoing > 0 {
            conn.execute(
                "UPDATE outgoing SET state = 'not_delivered', deadline = NULL, net_id = NULL
                 WHERE state = 'pending'",
                [],
            )?;
        }
        Ok(())
    }

    /// Return a sanitized, vacuumed SQLite image in memory along with its chat
    /// schema version, without ever writing plaintext `chat.db` bytes to disk
    /// (spec/backup.md §4, spec/vault.md §6).
    #[cfg(feature = "backup")]
    pub fn export_sanitized_db_bytes(
        &self,
        max_bytes: usize,
    ) -> Result<(u32, zeroize::Zeroizing<Vec<u8>>)> {
        #[cfg(feature = "at-rest")]
        if self.encrypted {
            return self.export_sanitized_encrypted_db_bytes(max_bytes);
        }
        let mut dst = rusqlite::Connection::open_in_memory()?;
        {
            let b = rusqlite::backup::Backup::new(&self.conn, &mut dst)?;
            b.run_to_completion(128, std::time::Duration::ZERO, None)?;
        }
        dst.pragma_update(None, "temp_store", "MEMORY")?;
        dst.pragma_update(None, "secure_delete", "ON")?;

        let me = self.id.node_id();
        let tx = dst.transaction()?;
        Self::sanitize_snapshot(&tx, me)?;
        tx.commit()?;

        // Consolidate into a single clean SQLite image with zero free-page
        // secret residue.
        dst.execute_batch("VACUUM;")?;
        let bytes = serialize_db_schema(&dst, c"main", max_bytes)?;
        drop(dst);
        Ok((store::SCHEMA, bytes))
    }

    /// Write a sanitized, vacuumed snapshot to `out_path` and return its chat
    /// schema version.
    #[cfg(feature = "backup")]
    pub fn export_sanitized_db(&self, out_path: &Path) -> Result<u32> {
        use std::io::Write as _;
        let (schema, bytes) =
            self.export_sanitized_db_bytes(crate::backup::MAX_DECOMPRESSED_BYTES)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let _ = std::fs::remove_file(out_path);
            opts.mode(0o600);
        }
        let mut f = opts
            .open(out_path)
            .with_context(|| format!("creating {}", out_path.display()))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(schema)
    }

    /// Snapshot an encrypted `chat.db` into an ephemeral encrypted temp DB
    /// (fresh random key that never leaves RAM), sanitize OpenMLS secrets and
    /// archived admin state + `VACUUM` while still encrypted, then export into
    /// an attached `:memory:` schema and serialize directly into RAM so
    /// plaintext chat history never touches disk (spec/vault.md §6).
    #[cfg(all(feature = "backup", feature = "at-rest"))]
    fn export_sanitized_encrypted_db_bytes(
        &self,
        max_bytes: usize,
    ) -> Result<(u32, zeroize::Zeroizing<Vec<u8>>)> {
        use rand::RngCore as _;
        use zeroize::Zeroizing;

        struct CleanupDb(std::path::PathBuf);
        impl Drop for CleanupDb {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
                for suffix in ["-wal", "-shm", "-journal"] {
                    let mut p = self.0.as_os_str().to_os_string();
                    p.push(suffix);
                    let _ = std::fs::remove_file(std::path::PathBuf::from(p));
                }
            }
        }

        let mut suffix = [0u8; 8];
        rand::rng().fill_bytes(&mut suffix);
        let hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
        let enc_tmp = self
            .dir
            .join(format!(".export-chat-{}-{hex}.enc.tmp", std::process::id()));
        let _guard = CleanupDb(enc_tmp.clone());

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&enc_tmp)
                .with_context(|| format!("creating {}", enc_tmp.display()))?;
        }

        let mut eph_key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(eph_key.as_mut());

        let mut enc_dst = rusqlite::Connection::open(&enc_tmp)?;
        crate::vault::apply_sqlcipher_key(&enc_dst, &eph_key, false)?;
        {
            let b = rusqlite::backup::Backup::new(&self.conn, &mut enc_dst)?;
            b.run_to_completion(128, std::time::Duration::ZERO, None)?;
        }
        enc_dst.pragma_update(None, "temp_store", "MEMORY")?;
        enc_dst.pragma_update(None, "journal_mode", "DELETE")?;
        enc_dst.pragma_update(None, "secure_delete", "ON")?;

        let me = self.id.node_id();
        let tx = enc_dst.transaction()?;
        Self::sanitize_snapshot(&tx, me)?;
        tx.commit()?;
        enc_dst.execute_batch("VACUUM;")?;

        let bytes = crate::vault::export_encrypted_conn_to_plaintext_bytes(&enc_dst, max_bytes)?;
        drop(enc_dst);
        Ok((store::SCHEMA, bytes))
    }

    /// Restore owned conversations as closed history and request fresh MLS
    /// state for active member conversations using their saved rejoin proofs.
    #[cfg(feature = "backup")]
    pub fn recover_after_import(&mut self) -> Result<RestoreSummary> {
        let me = self.id.node_id();
        let tx = self.conn.transaction()?;
        // Older exporters included active administrator keys and unused offers.
        Self::sanitize_snapshot(&tx, me)?;
        let mut summary = RestoreSummary::default();
        for conv in store::conversations(&tx)? {
            if conv.admin == me {
                summary.admin_archived.insert(conv.tag);
            } else if conv.closed
                && store::join_state(&tx, conv.tag)?.as_deref() != Some("rejoining")
            {
                summary.closed_member.insert(conv.tag);
            } else {
                // Also a closed one waiting to rejoin: its stored Knock's
                // private keys weren't exported.
                let join: Option<(String, Vec<u8>)> = tx
                    .query_row(
                        "SELECT state, knock FROM joins WHERE tag = ?1",
                        params![&conv.tag.0[..]],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((state, old_knock)) = join else {
                    store::set_out_of_sync(&tx, conv.tag, true)?;
                    continue;
                };
                if state == "leaving" {
                    // Non-admin MLS state was stripped at export; close cleanly
                    // so the conversation isn't stuck waiting on an unreadable commit.
                    tx.execute(
                        "UPDATE conversations SET closed = 1, out_of_sync = 0 WHERE tag = ?1",
                        params![&conv.tag.0[..]],
                    )?;
                    tx.execute(
                        "DELETE FROM migrations WHERE old_tag = ?1",
                        params![&conv.tag.0[..]],
                    )?;
                    summary.closed_member.insert(conv.tag);
                    continue;
                }
                let Some(Envelope {
                    body: Body::Knock { proof, .. },
                    ..
                }) = Envelope::decode(&old_knock)?
                else {
                    bail!("stored knock for {:?} is not a knock", conv.tag);
                };
                let knock = Self::knock(&tx, &self.id, conv.tag, proof, conv.group_type)?;
                tx.execute(
                    "UPDATE joins SET state = 'rejoining', knock = ?2, group_full = 0
                     WHERE tag = ?1",
                    params![&conv.tag.0[..], &knock],
                )?;
                store::set_out_of_sync(&tx, conv.tag, true)?;
                Self::push(
                    &tx,
                    &Action::SendTo {
                        dest: conv.admin,
                        payload: knock,
                    },
                )?;
                summary.member_rejoins += 1;
            }
        }

        if let Some((name, counter)) = store::own_name(&tx)? {
            store::set_own_name(&tx, &name, counter.saturating_add(1))?;
        }

        tx.commit()?;
        Ok(summary)
    }

    /// Current `chat.db` schema version (used by backup validation).
    pub const fn schema_version() -> u32 {
        store::SCHEMA
    }

    /// Lowest `chat.db` schema version this build migrates from.
    pub const fn schema_floor() -> u32 {
        store::TRACK.floor
    }
}

#[cfg(test)]
mod tests;
