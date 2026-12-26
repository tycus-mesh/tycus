//! The Dart-facing API: app-core's facade, one function each. The types
//! mirror app-core's so the codegen sees them in this crate. app-core's
//! enums with data become a struct with one optional part per kind (the
//! codegen makes such enums freezed classes, which this app doesn't use).

use crate::frb_generated::StreamSink;

/// Every call's result: an [`AppError`] on failure.
pub type Result<T> = std::result::Result<T, AppError>;

/// A failure: its kind, for the UI to say plainly, and its full text (see
/// `app_core::error_kind`).
#[derive(Debug)]
pub struct AppError {
    pub kind: ErrorKind,
    pub detail: String,
}

/// See `app_core::ErrorKind`.
#[derive(Debug)]
pub enum ErrorKind {
    NotStarted,
    NotJoined,
    InvalidInvitation,
    IssuerUnreachable,
    CommitUncertain,
    Other,
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        let kind = match app_core::error_kind(&e) {
            app_core::ErrorKind::NotStarted => ErrorKind::NotStarted,
            app_core::ErrorKind::NotJoined => ErrorKind::NotJoined,
            app_core::ErrorKind::InvalidInvitation => ErrorKind::InvalidInvitation,
            app_core::ErrorKind::IssuerUnreachable => ErrorKind::IssuerUnreachable,
            app_core::ErrorKind::CommitUncertain => ErrorKind::CommitUncertain,
            app_core::ErrorKind::Other => ErrorKind::Other,
        };
        Self {
            kind,
            detail: format!("{e:#}"),
        }
    }
}

pub struct Me {
    pub id: String,
    pub name: String,
}

/// Shared group avatar (see `app_core::GroupAvatar`).
pub struct GroupAvatar {
    pub color: u8,
    pub emoji: Option<String>,
    pub icon: Option<u8>,
}

/// Per-member activity metadata inside a conversation (see
/// `app_core::MemberInfo`).
pub struct MemberInfo {
    pub id: String,
    pub last_active_s: Option<i64>,
    pub joined_epoch: Option<u64>,
}

pub struct PendingMigration {
    pub new_tag: String,
    pub new_admin: String,
    pub from_node: String,
    pub from_admin: bool,
    pub reason: u8,
    pub received_at_s: i64,
    /// Whether the replacement is a post-quantum group.
    pub post_quantum: bool,
}

pub struct Conversation {
    pub id: String,
    pub name: String,
    pub avatar: Option<GroupAvatar>,
    pub admin: String,
    pub is_admin: bool,
    pub has_mailbox: bool,
    /// Current mailboxes serving this conversation, in priority order (32-hex node IDs).
    pub mailboxes: Vec<String>,
    /// Active listed mailboxes not yet confirmed by a `Stored` ack (admin only on
    /// open conversations; empty otherwise; 32-hex node IDs).
    pub unconfirmed_mailboxes: Vec<String>,
    /// Mailboxes automatically removed after refusing `Join` as full until
    /// dismissed or re-added (admin only on open conversations; empty otherwise;
    /// 32-hex node IDs).
    pub full_refused_mailboxes: Vec<String>,
    pub members: Vec<String>,
    pub member_info: Vec<MemberInfo>,
    pub closed: bool,
    pub out_of_sync: bool,
    pub rejoining: bool,
    pub leaving: bool,
    pub unacked: u32,
    pub not_delivered: u32,
    /// Others' messages since the user last read it ([`mark_read`]).
    pub unread: u32,
    /// Its latest message, for a preview (see `app_core::Conversation`).
    pub last: Option<LastMessage>,
    /// Superseded ancestor conversation tag (hex), if any.
    pub replaces_tag: Option<String>,
    /// All superseded ancestor tags (hex) in this conversation's re-home chain.
    pub ancestor_tags: Vec<String>,
    /// Undismissed incoming migration notices for this conversation.
    pub pending_migrations: Vec<PendingMigration>,
    /// Old-roster members invited via an active re-home offer who have not yet joined.
    pub pending_rehome_members: Vec<String>,
    /// Unix seconds of the last completed PCS leaf-key rotation (or join/create).
    pub last_pcs_at_s: i64,
    /// Whether this member has an uncommitted `UpdateProposal` pending in the current epoch.
    pub pcs_pending: bool,
    /// Whether this is a post-quantum group (at most 8 members).
    pub post_quantum: bool,
}

/// A conversation asked to join or rejoin, waiting for its admin (see
/// `app_core::WaitingJoin`).
pub struct WaitingJoin {
    pub id: String,
    pub admin: String,
    pub group_full: bool,
}

/// A conversation's latest message, shortened (see
/// `app_core::LastMessage`).
pub struct LastMessage {
    pub from: String,
    pub mine: bool,
    pub text: String,
    pub at_s: i64,
}

pub enum MediaKind {
    Photo,
    Audio,
    Video,
}

pub struct Attachment {
    pub media_kind: MediaKind,
    pub mime: String,
    pub blob_id: String,
    pub plaintext_size: u32,
    pub ciphertext_size: u32,
    pub width: u16,
    pub height: u16,
    pub duration_ms: u32,
    pub preview: Vec<u8>,
    pub local_path: Option<String>,
}

pub enum MediaTransferState {
    Idle,
    Uploading,
    Downloading,
    Done,
    Failed,
}

pub struct MediaTransfer {
    pub state: MediaTransferState,
    pub bytes_done: u32,
    pub bytes_total: u32,
    pub local_path: Option<String>,
    pub error: Option<String>,
}

pub struct MediaCacheStats {
    pub bytes: u64,
    pub files: u32,
    pub max_bytes: u64,
}

pub enum AutoDownloadPolicy {
    AnyIp,
    WifiOnly,
    Manual,
}

pub enum DeliveryTransport {
    Quic,
    Lora,
}

pub struct LiveDeliveryMeta {
    pub hops: u8,
    pub age_ms: u32,
    pub via: String,
    pub transport: DeliveryTransport,
    pub rssi_dbm: Option<i16>,
    pub snr_qdb: Option<i8>,
}

pub struct MailboxDeliveryMeta {
    pub mailbox: String,
}

/// How an incoming message reached this device: `live` or `mailbox`.
pub struct MessageMeta {
    pub live: Option<LiveDeliveryMeta>,
    pub mailbox: Option<MailboxDeliveryMeta>,
}

pub struct Reaction {
    pub from: String,
    pub mine: bool,
    pub emoji: String,
    pub at_s: i64,
}

pub struct Message {
    pub from: String,
    pub mine: bool,
    pub id: String,
    pub text: String,
    pub attachment: Option<Attachment>,
    /// When this device sent or received it: Unix seconds, by this
    /// device's clock.
    pub at_s: i64,
    pub delivery: Option<String>,
    pub attempts: Option<u32>,
    pub meta: Option<MessageMeta>,
    /// Owning conversation tag (hex); may name a superseded ancestor in a
    /// stitched timeline.
    pub origin_tag: String,
    /// Non-null for quiet system dividers (e.g. `"moved"` at a re-home boundary).
    pub system_divider: Option<String>,
    /// Active emoji reactions on this message, ordered chronologically by receipt.
    pub reactions: Vec<Reaction>,
}

pub struct Peer {
    pub id: String,
    pub name: String,
    pub up: bool,
}

/// A chat member's self-asserted display name (spec/mls.md §4).
pub struct MemberName {
    pub id: String,
    pub name: String,
}

pub struct Status {
    pub issuer: Option<String>,
    /// The next hop of the route to the issuer (see `app_core::Status`).
    pub issuer_route: Option<String>,
    /// Whether this device may invite standard nodes onto the network.
    pub can_invite: bool,
    pub links_up: Vec<String>,
    pub held: Vec<String>,
    pub sync_error: Option<String>,
    pub dropped: Vec<String>,
    /// Each interface's state, in configuration order.
    pub interfaces: Vec<InterfaceStatus>,
}

/// Non-secret summary of a `msg1:` invitation token (see `app_core::InviteInfo`).
pub struct InviteInfo {
    pub issuer: String,
    pub is_admin: bool,
    pub has_offer: bool,
}

/// An interface's state: `quic` or `radio`, by its kind.
pub struct InterfaceStatus {
    pub name: String,
    pub quic: Option<QuicState>,
    pub radio: Option<RadioState>,
}

pub struct QuicState {
    pub links_up: Vec<String>,
}

pub struct RadioState {
    pub on: bool,
    pub running: bool,
    pub boot: Option<u16>,
    pub neighbors: Vec<String>,
    pub collisions: Vec<Collision>,
    pub last_error: Option<String>,
}

pub struct Collision {
    pub node: String,
    pub hellos: u64,
}

pub struct Medium {
    pub name: String,
    pub frequency_hz: u32,
    pub bandwidth_hz: u32,
    pub spreading_factor: u8,
    pub coding_rate: u8,
    pub duty: f64,
}

pub struct RadioParams {
    pub frequency_hz: u32,
    pub bandwidth_hz: u32,
    pub spreading_factor: u8,
    pub coding_rate: u8,
    pub duty: f64,
}

/// How the app reaches an RNode.
pub enum Transport {
    Ble,
    Usb,
}

/// A saved interface: `quic` or `rnode`, by its kind.
pub struct InterfaceConfig {
    pub name: String,
    pub quic: Option<QuicConfig>,
    pub rnode: Option<RnodeConfig>,
}

pub struct QuicConfig {
    pub listen: String,
    pub cost: u32,
}

pub struct RnodeConfig {
    pub transport: Transport,
    pub device: String,
    pub on: bool,
    pub medium: Medium,
    pub params: RadioParams,
    pub overridden: bool,
    pub txp: u8,
    pub addr: u16,
}

pub struct InterfaceSettings {
    pub txp: u8,
    pub addr: u16,
    pub medium: String,
    pub params: RadioParams,
    pub on: bool,
}

impl From<app_core::Me> for Me {
    fn from(m: app_core::Me) -> Self {
        Self {
            id: m.id,
            name: m.name,
        }
    }
}

impl From<app_core::GroupAvatar> for GroupAvatar {
    fn from(a: app_core::GroupAvatar) -> Self {
        Self {
            color: a.color,
            emoji: a.emoji,
            icon: a.icon,
        }
    }
}

impl From<GroupAvatar> for app_core::GroupAvatar {
    fn from(a: GroupAvatar) -> Self {
        Self {
            color: a.color,
            emoji: a.emoji,
            icon: a.icon,
        }
    }
}

impl From<app_core::MemberInfo> for MemberInfo {
    fn from(m: app_core::MemberInfo) -> Self {
        Self {
            id: m.id,
            last_active_s: m.last_active_s,
            joined_epoch: m.joined_epoch,
        }
    }
}

impl From<app_core::Conversation> for Conversation {
    fn from(c: app_core::Conversation) -> Self {
        Self {
            id: c.id,
            name: c.name,
            avatar: c.avatar.map(Into::into),
            admin: c.admin,
            is_admin: c.is_admin,
            has_mailbox: c.has_mailbox,
            mailboxes: c.mailboxes,
            unconfirmed_mailboxes: c.unconfirmed_mailboxes,
            full_refused_mailboxes: c.full_refused_mailboxes,
            members: c.members,
            member_info: c.member_info.into_iter().map(Into::into).collect(),
            closed: c.closed,
            out_of_sync: c.out_of_sync,
            rejoining: c.rejoining,
            leaving: c.leaving,
            unacked: c.unacked,
            not_delivered: c.not_delivered,
            unread: c.unread,
            last: c.last.map(Into::into),
            replaces_tag: c.replaces_tag,
            ancestor_tags: c.ancestor_tags,
            pending_migrations: c.pending_migrations.into_iter().map(Into::into).collect(),
            pending_rehome_members: c.pending_rehome_members,
            last_pcs_at_s: c.last_pcs_at_s,
            pcs_pending: c.pcs_pending,
            post_quantum: c.post_quantum,
        }
    }
}

impl From<app_core::PendingMigration> for PendingMigration {
    fn from(m: app_core::PendingMigration) -> Self {
        Self {
            new_tag: m.new_tag,
            new_admin: m.new_admin,
            from_node: m.from_node,
            from_admin: m.from_admin,
            reason: m.reason,
            received_at_s: m.received_at_s,
            post_quantum: m.post_quantum,
        }
    }
}

impl From<app_core::LastMessage> for LastMessage {
    fn from(l: app_core::LastMessage) -> Self {
        Self {
            from: l.from,
            mine: l.mine,
            text: l.text,
            at_s: l.at_s,
        }
    }
}

impl From<app_core::MediaKind> for MediaKind {
    fn from(k: app_core::MediaKind) -> Self {
        match k {
            app_core::MediaKind::Photo => Self::Photo,
            app_core::MediaKind::Audio => Self::Audio,
            app_core::MediaKind::Video => Self::Video,
        }
    }
}

impl From<app_core::Attachment> for Attachment {
    fn from(a: app_core::Attachment) -> Self {
        Self {
            media_kind: a.media_kind.into(),
            mime: a.mime,
            blob_id: a.blob_id,
            plaintext_size: a.plaintext_size,
            ciphertext_size: a.ciphertext_size,
            width: a.width,
            height: a.height,
            duration_ms: a.duration_ms,
            preview: a.preview,
            local_path: a.local_path,
        }
    }
}

impl From<app_core::MediaTransferState> for MediaTransferState {
    fn from(s: app_core::MediaTransferState) -> Self {
        match s {
            app_core::MediaTransferState::Idle => Self::Idle,
            app_core::MediaTransferState::Uploading => Self::Uploading,
            app_core::MediaTransferState::Downloading => Self::Downloading,
            app_core::MediaTransferState::Done => Self::Done,
            app_core::MediaTransferState::Failed => Self::Failed,
        }
    }
}

impl From<app_core::MediaTransfer> for MediaTransfer {
    fn from(t: app_core::MediaTransfer) -> Self {
        Self {
            state: t.state.into(),
            bytes_done: t.bytes_done,
            bytes_total: t.bytes_total,
            local_path: t.local_path,
            error: t.error,
        }
    }
}

impl From<app_core::MediaCacheStats> for MediaCacheStats {
    fn from(s: app_core::MediaCacheStats) -> Self {
        Self {
            bytes: s.bytes,
            files: s.files,
            max_bytes: s.max_bytes,
        }
    }
}

impl From<app_core::AutoDownloadPolicy> for AutoDownloadPolicy {
    fn from(p: app_core::AutoDownloadPolicy) -> Self {
        match p {
            app_core::AutoDownloadPolicy::AnyIp => Self::AnyIp,
            app_core::AutoDownloadPolicy::WifiOnly => Self::WifiOnly,
            app_core::AutoDownloadPolicy::Manual => Self::Manual,
        }
    }
}

impl From<AutoDownloadPolicy> for app_core::AutoDownloadPolicy {
    fn from(p: AutoDownloadPolicy) -> Self {
        match p {
            AutoDownloadPolicy::AnyIp => Self::AnyIp,
            AutoDownloadPolicy::WifiOnly => Self::WifiOnly,
            AutoDownloadPolicy::Manual => Self::Manual,
        }
    }
}

impl From<app_core::DeliveryTransport> for DeliveryTransport {
    fn from(t: app_core::DeliveryTransport) -> Self {
        match t {
            app_core::DeliveryTransport::Quic => Self::Quic,
            app_core::DeliveryTransport::Lora => Self::Lora,
        }
    }
}

impl From<app_core::MessageMeta> for MessageMeta {
    fn from(m: app_core::MessageMeta) -> Self {
        match m {
            app_core::MessageMeta::Live {
                hops,
                age_ms,
                via,
                transport,
                rssi_dbm,
                snr_qdb,
            } => Self {
                live: Some(LiveDeliveryMeta {
                    hops,
                    age_ms,
                    via,
                    transport: transport.into(),
                    rssi_dbm,
                    snr_qdb,
                }),
                mailbox: None,
            },
            app_core::MessageMeta::Mailbox { mailbox } => Self {
                live: None,
                mailbox: Some(MailboxDeliveryMeta { mailbox }),
            },
        }
    }
}

impl From<app_core::Reaction> for Reaction {
    fn from(r: app_core::Reaction) -> Self {
        Self {
            from: r.from,
            mine: r.mine,
            emoji: r.emoji,
            at_s: r.at_s,
        }
    }
}

impl From<app_core::Message> for Message {
    fn from(m: app_core::Message) -> Self {
        Self {
            from: m.from,
            mine: m.mine,
            id: m.id,
            text: m.text,
            attachment: m.attachment.map(Into::into),
            at_s: m.at_s,
            delivery: m.delivery,
            attempts: m.attempts,
            meta: m.meta.map(Into::into),
            origin_tag: m.origin_tag,
            system_divider: m.system_divider,
            reactions: m.reactions.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<app_core::Peer> for Peer {
    fn from(p: app_core::Peer) -> Self {
        Self {
            id: p.id,
            name: p.name,
            up: p.up,
        }
    }
}

impl From<app_core::MemberName> for MemberName {
    fn from(n: app_core::MemberName) -> Self {
        Self {
            id: n.id,
            name: n.name,
        }
    }
}

impl From<app_core::InviteInfo> for InviteInfo {
    fn from(i: app_core::InviteInfo) -> Self {
        Self {
            issuer: i.issuer,
            is_admin: i.is_admin,
            has_offer: i.has_offer,
        }
    }
}

impl From<app_core::Status> for Status {
    fn from(s: app_core::Status) -> Self {
        Self {
            issuer: s.issuer,
            issuer_route: s.issuer_route,
            can_invite: s.can_invite,
            links_up: s.links_up,
            held: s.held,
            sync_error: s.sync_error,
            dropped: s.dropped,
            interfaces: s.interfaces.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<app_core::InterfaceStatus> for InterfaceStatus {
    fn from(i: app_core::InterfaceStatus) -> Self {
        let (quic, radio) = match i.state {
            app_core::InterfaceState::Quic { links_up } => (Some(QuicState { links_up }), None),
            app_core::InterfaceState::Radio {
                on,
                running,
                boot,
                neighbors,
                collisions,
                last_error,
            } => (
                None,
                Some(RadioState {
                    on,
                    running,
                    boot,
                    neighbors,
                    collisions: collisions.into_iter().map(Into::into).collect(),
                    last_error,
                }),
            ),
        };
        Self {
            name: i.name,
            quic,
            radio,
        }
    }
}

impl From<app_core::Collision> for Collision {
    fn from(c: app_core::Collision) -> Self {
        Self {
            node: c.node,
            hellos: c.hellos,
        }
    }
}

impl From<app_core::Medium> for Medium {
    fn from(m: app_core::Medium) -> Self {
        Self {
            name: m.name,
            frequency_hz: m.frequency_hz,
            bandwidth_hz: m.bandwidth_hz,
            spreading_factor: m.spreading_factor,
            coding_rate: m.coding_rate,
            duty: m.duty,
        }
    }
}

impl From<app_core::RadioParams> for RadioParams {
    fn from(p: app_core::RadioParams) -> Self {
        Self {
            frequency_hz: p.frequency_hz,
            bandwidth_hz: p.bandwidth_hz,
            spreading_factor: p.spreading_factor,
            coding_rate: p.coding_rate,
            duty: p.duty,
        }
    }
}

impl From<RadioParams> for app_core::RadioParams {
    fn from(p: RadioParams) -> Self {
        Self {
            frequency_hz: p.frequency_hz,
            bandwidth_hz: p.bandwidth_hz,
            spreading_factor: p.spreading_factor,
            coding_rate: p.coding_rate,
            duty: p.duty,
        }
    }
}

impl From<app_core::Transport> for Transport {
    fn from(t: app_core::Transport) -> Self {
        match t {
            app_core::Transport::Ble => Transport::Ble,
            app_core::Transport::Usb => Transport::Usb,
        }
    }
}

impl From<Transport> for app_core::Transport {
    fn from(t: Transport) -> Self {
        match t {
            Transport::Ble => app_core::Transport::Ble,
            Transport::Usb => app_core::Transport::Usb,
        }
    }
}

impl From<app_core::InterfaceConfig> for InterfaceConfig {
    fn from(i: app_core::InterfaceConfig) -> Self {
        let (quic, rnode) = match i.kind {
            app_core::InterfaceKind::Quic { listen, cost } => {
                (Some(QuicConfig { listen, cost }), None)
            }
            app_core::InterfaceKind::Rnode {
                transport,
                device,
                on,
                medium,
                params,
                overridden,
                txp,
                addr,
            } => (
                None,
                Some(RnodeConfig {
                    transport: transport.into(),
                    device,
                    on,
                    medium: medium.into(),
                    params: params.into(),
                    overridden,
                    txp,
                    addr,
                }),
            ),
        };
        Self {
            name: i.name,
            quic,
            rnode,
        }
    }
}

impl From<InterfaceSettings> for app_core::InterfaceSettings {
    fn from(s: InterfaceSettings) -> Self {
        Self {
            txp: s.txp,
            addr: s.addr,
            medium: s.medium,
            params: s.params.into(),
            on: s.on,
        }
    }
}

/// Start this process's node on `data_dir` (see `app_core::start`).
pub fn start(data_dir: String, name: String) -> Result<Me> {
    Ok(app_core::start(&data_dir, &name)?.into())
}

/// Gracefully stop the running node in this process (see `app_core::stop`).
pub fn stop() -> Result<()> {
    Ok(app_core::stop()?)
}

/// Whether a node is currently running in this process.
pub fn is_started() -> bool {
    app_core::is_started()
}

/// A tick for every change the UI may show; ask again on each.
pub fn changes(sink: StreamSink<u64>) -> Result<()> {
    let n = std::sync::atomic::AtomicU64::new(0);
    app_core::on_change(move || {
        let i = n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = sink.add(i);
    })?;
    Ok(())
}

pub fn me() -> Result<Me> {
    Ok(app_core::me()?.into())
}

/// Change this device's display name and broadcast it to every active
/// conversation (see `app_core::set_name`).
pub fn set_name(name: String) -> Result<String> {
    Ok(app_core::set_name(&name)?)
}

/// Every member's received display name (see `app_core::names`).
pub fn names() -> Result<Vec<MemberName>> {
    Ok(app_core::names()?.into_iter().map(Into::into).collect())
}

pub fn join(token: String) -> Result<()> {
    Ok(app_core::join(&token)?)
}

pub fn conversations() -> Result<Vec<Conversation>> {
    Ok(app_core::conversations()?
        .into_iter()
        .map(Into::into)
        .collect())
}

/// Conversations waiting for their admin (see `app_core::waiting_joins`).
pub fn waiting_joins() -> Result<Vec<WaitingJoin>> {
    Ok(app_core::waiting_joins()?
        .into_iter()
        .map(|j| WaitingJoin {
            id: j.id,
            admin: j.admin,
            group_full: j.group_full,
        })
        .collect())
}

pub fn create(name: String, avatar: Option<GroupAvatar>, post_quantum: bool) -> Result<String> {
    Ok(app_core::create_with_avatar(
        &name,
        avatar.map(Into::into),
        post_quantum,
    )?)
}

/// Set, change, or clear a conversation's shared name and avatar (admin only,
/// see `app_core::set_group_meta`).
pub fn set_group_meta(conv: String, name: String, avatar: Option<GroupAvatar>) -> Result<String> {
    Ok(app_core::set_group_meta(
        &conv,
        &name,
        avatar.map(Into::into),
    )?)
}

/// Replace a conversation's mailbox list in priority order (admin only, see
/// `app_core::set_group_mailboxes`).
pub fn set_group_mailboxes(conv: String, mailboxes: Vec<String>) -> Result<()> {
    Ok(app_core::set_group_mailboxes(&conv, mailboxes)?)
}

/// Re-send `Join` to every listed mailbox and re-broadcast the current
/// `GroupMailboxes` list without bumping its version (admin only, see
/// `app_core::refresh_group_mailboxes`).
pub fn refresh_group_mailboxes(conv: String) -> Result<()> {
    Ok(app_core::refresh_group_mailboxes(&conv)?)
}

/// Clear any full-mailbox refusal notices for `conv` (admin only, see
/// `app_core::dismiss_mailbox_full_notices`).
pub fn dismiss_mailbox_full_notices(conv: String) -> Result<()> {
    Ok(app_core::dismiss_mailbox_full_notices(&conv)?)
}

pub fn offer(conv: String) -> Result<String> {
    Ok(app_core::offer(&conv)?)
}

pub fn accept(offer: String) -> Result<()> {
    Ok(app_core::accept(&offer)?)
}

pub fn history(conv: String) -> Result<Vec<Message>> {
    Ok(app_core::history(&conv)?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub fn send(conv: String, text: String) -> Result<()> {
    Ok(app_core::send(&conv, &text)?)
}

/// Process, encrypt, upload, and publish a photo to `conv` (see
/// `app_core::send_photo`).
pub fn send_photo(conv: String, source_path: String, caption: String) -> Result<()> {
    Ok(app_core::send_photo(&conv, &source_path, &caption)?)
}

/// Encode, encrypt, upload, and publish an Ogg/Opus voice note to `conv` (see
/// `app_core::send_voice_note`).
pub fn send_voice_note(conv: String, source_path: String, caption: String) -> Result<()> {
    Ok(app_core::send_voice_note(&conv, &source_path, &caption)?)
}

/// Validate, stream-encrypt, upload, and publish a transcoded MP4 video clip
/// to `conv` (see `app_core::send_video`).
pub fn send_video(
    conv: String,
    video_path: String,
    poster_path: Option<String>,
    width: u16,
    height: u16,
    duration_ms: u32,
    caption: String,
) -> Result<()> {
    Ok(app_core::send_video(
        &conv,
        &video_path,
        poster_path.as_deref(),
        width,
        height,
        duration_ms,
        &caption,
    )?)
}

/// Decode a cached Ogg/Opus voice note into a temporary PCM WAV file for
/// playback on platforms without native `.ogg` support (see
/// `app_core::decode_audio_wav`).
pub fn decode_audio_wav(source_path: String) -> Result<String> {
    Ok(app_core::decode_audio_wav(&source_path)?)
}

/// Download and decrypt attachment from one history message into the local LRU cache
/// (see `app_core::download_attachment`). Returns the local file path.
pub fn download_attachment(conv: String, sender: String, message_id: String) -> Result<String> {
    Ok(app_core::download_attachment(&conv, &sender, &message_id)?)
}

/// Current transfer status or cached path for the addressed attachment message.
pub fn attachment_status(
    conv: String,
    sender: String,
    message_id: String,
) -> Result<MediaTransfer> {
    Ok(app_core::attachment_status(&conv, &sender, &message_id)?.into())
}

/// Cancel an in-flight upload or download for the addressed attachment message.
pub fn cancel_attachment(conv: String, sender: String, message_id: String) -> Result<()> {
    Ok(app_core::cancel_attachment(&conv, &sender, &message_id)?)
}

/// Decrypted local media cache stats (bytes, file count, ceiling).
pub fn media_cache_stats() -> Result<MediaCacheStats> {
    Ok(app_core::media_cache_stats()?.into())
}

/// Clear all decrypted local media cache files.
pub fn media_cache_clear() -> Result<()> {
    Ok(app_core::media_cache_clear()?)
}

/// Current auto-download preference for photos/voice notes.
pub fn media_auto_download() -> Result<AutoDownloadPolicy> {
    Ok(app_core::media_auto_download()?.into())
}

/// Save auto-download preference.
pub fn set_media_auto_download(policy: AutoDownloadPolicy) -> Result<()> {
    Ok(app_core::set_media_auto_download(policy.into())?)
}

pub fn retry(conv: String, msg: String) -> Result<()> {
    Ok(app_core::retry(&conv, &msg)?)
}

/// Set, replace, or remove (`emoji == ""`) this device's emoji reaction on a
/// message (see `app_core::react`).
pub fn react(conv: String, from: String, msg: String, emoji: String) -> Result<()> {
    Ok(app_core::react(&conv, &from, &msg, &emoji)?)
}

/// Remove a message from this device's local history (see
/// `app_core::delete_message`).
pub fn delete_message(conv: String, from: String, msg: String) -> Result<()> {
    Ok(app_core::delete_message(&conv, &from, &msg)?)
}

/// Mark everything in `conv` so far as read (see `app_core::mark_read`).
pub fn mark_read(conv: String) -> Result<()> {
    Ok(app_core::mark_read(&conv)?)
}

pub fn leave(conv: String) -> Result<()> {
    Ok(app_core::leave(&conv)?)
}

/// Delete conversation `conv` (see `app_core::delete_conversation`).
pub fn delete_conversation(conv: String) -> Result<()> {
    Ok(app_core::delete_conversation(&conv)?)
}

pub fn remove(conv: String, member: String) -> Result<()> {
    Ok(app_core::remove(&conv, &member)?)
}

pub fn rejoin(conv: String) -> Result<()> {
    Ok(app_core::rejoin(&conv)?)
}

/// Rotate this device's MLS leaf encryption key for `conv` (see
/// `app_core::rotate_key`, spec/mls.md §6).
pub fn rotate_key(conv: String) -> Result<()> {
    Ok(app_core::rotate_key(&conv)?)
}

/// Re-home `old_tag` into a fresh group administered by this device (see
/// `app_core::rehome_conversation`). Returns the new conversation tag (hex).
pub fn rehome_conversation(
    old_tag: String,
    recipients: Option<Vec<String>>,
    post_quantum: bool,
) -> Result<String> {
    Ok(app_core::rehome_conversation(
        &old_tag,
        recipients,
        post_quantum,
    )?)
}

/// Accept a received migration notice `(old_tag, new_tag)` (see
/// `app_core::accept_migration`).
pub fn accept_migration(old_tag: String, new_tag: String) -> Result<()> {
    Ok(app_core::accept_migration(&old_tag, &new_tag)?)
}

/// Dismiss a received migration notice locally (see
/// `app_core::dismiss_migration`).
pub fn dismiss_migration(old_tag: String, new_tag: String) -> Result<bool> {
    Ok(app_core::dismiss_migration(&old_tag, &new_tag)?)
}

/// Re-send unicast move notices for re-homed conversation `conv` to every
/// pending old-roster member (see `app_core::resend_migration_offers`).
pub fn resend_migration_offers(conv: String) -> Result<u32> {
    Ok(app_core::resend_migration_offers(&conv)?)
}

pub fn peers() -> Result<Vec<Peer>> {
    Ok(app_core::peers()?.into_iter().map(Into::into).collect())
}

pub fn status() -> Result<Status> {
    Ok(app_core::status()?.into())
}

/// Request a single-use standard-node network invitation (`msg1:…`,
/// spec/enroll.md §7), optionally embedding a `chat2:` offer for `conv`.
pub fn network_invite(ttl_s: u32, conv: Option<String>) -> Result<String> {
    Ok(app_core::network_invite(ttl_s, conv.as_deref())?)
}

/// Inspect a `msg1:` invitation token without enrolling (see `app_core::inspect_invite`).
pub fn inspect_invite(token: String) -> Result<InviteInfo> {
    Ok(app_core::inspect_invite(&token)?.into())
}

/// Update an already-joined device's network credential from a `msg1:` token
/// without accepting any embedded conversation offer (see `app_core::reenroll`).
pub fn reenroll(token: String) -> Result<()> {
    Ok(app_core::reenroll(&token)?)
}

pub fn log_tail(lines: u32) -> Result<Vec<String>> {
    Ok(app_core::log_tail(lines as usize)?)
}

/// Signal that the device network changed or the app resumed from background
/// (see `app_core::network_changed`).
pub fn network_changed() -> Result<()> {
    Ok(app_core::network_changed()?)
}

/// The radio media this node holds (see `app_core::radio_media`).
pub fn radio_media() -> Result<Vec<Medium>> {
    Ok(app_core::radio_media()?
        .into_iter()
        .map(Into::into)
        .collect())
}

/// The saved interfaces (see `app_core::interfaces`).
pub fn interfaces() -> Result<Vec<InterfaceConfig>> {
    Ok(app_core::interfaces()?
        .into_iter()
        .map(Into::into)
        .collect())
}

/// The address `interface_add` would choose on `medium` when given none
/// (see `app_core::suggest_addr`).
pub fn suggest_addr(medium: String) -> Result<u16> {
    Ok(app_core::suggest_addr(&medium)?)
}

/// Add a radio interface, at once (see `app_core::interface_add`).
pub fn interface_add(
    name: String,
    transport: Transport,
    device: String,
    medium: String,
    txp: u8,
    addr: Option<u16>,
) -> Result<InterfaceConfig> {
    Ok(app_core::interface_add(&name, transport.into(), &device, &medium, txp, addr)?.into())
}

/// Set a radio interface, at once (see `app_core::interface_set`).
pub fn interface_set(name: String, settings: InterfaceSettings) -> Result<InterfaceConfig> {
    Ok(app_core::interface_set(&name, settings.into())?.into())
}

/// Remove a radio interface (see `app_core::interface_remove`); detach
/// its stream first.
pub fn interface_remove(name: String) -> Result<()> {
    Ok(app_core::interface_remove(&name)?)
}

/// Attach the RNode's byte stream to radio interface `name` (see
/// `app_core::radio_attach`): the stream returned carries the bytes to
/// write to the RNode, and closes when the attached stream ends; push what
/// the RNode sends with [`radio_push`].
pub fn radio_attach(name: String, out: StreamSink<Vec<u8>>) -> Result<()> {
    app_core::radio_attach(&name, move |b| {
        let _ = out.add(b);
    })?;
    Ok(())
}

/// Bytes interface `name`'s RNode sent, for its attached stream.
pub fn radio_push(name: String, bytes: Vec<u8>) -> Result<()> {
    Ok(app_core::radio_push(&name, &bytes)?)
}

/// Detach interface `name`'s RNode stream: the interface stops.
pub fn radio_detach(name: String) -> Result<()> {
    Ok(app_core::radio_detach(&name)?)
}

/// Result of creating an encrypted `.tycus` identity backup (see
/// `app_core::BackupResult`).
pub struct BackupResult {
    pub path: String,
    pub recovery_code: String,
    pub bytes: u64,
    pub has_network: bool,
    pub media_count: u32,
    pub admin_groups: u32,
}

/// Result of restoring an encrypted `.tycus` identity backup (see
/// `app_core::RestoreResult`).
pub struct RestoreResult {
    pub id: String,
    pub has_network: bool,
    pub media_count: u32,
    pub member_rejoins: u32,
    pub admin_archived: u32,
}

impl From<app_core::BackupResult> for BackupResult {
    fn from(mut b: app_core::BackupResult) -> Self {
        Self {
            path: std::mem::take(&mut b.path),
            recovery_code: std::mem::take(&mut b.recovery_code),
            bytes: b.bytes,
            has_network: b.has_network,
            media_count: b.media_count,
            admin_groups: b.admin_groups,
        }
    }
}

impl From<app_core::RestoreResult> for RestoreResult {
    fn from(r: app_core::RestoreResult) -> Self {
        Self {
            id: r.id,
            has_network: r.has_network,
            media_count: r.media_count,
            member_rejoins: r.member_rejoins,
            admin_archived: r.admin_archived,
        }
    }
}

/// Export this device's encrypted `.tycus` identity backup to `out_path`
/// protected by a fresh 30-digit recovery code (see `app_core::export_backup`).
pub fn export_backup(out_path: String) -> Result<BackupResult> {
    Ok(app_core::export_backup(&out_path)?.into())
}

/// Restore an encrypted `.tycus` backup at a new `data_dir` path
/// before calling `start` (see `app_core::import_backup`).
pub fn import_backup(
    data_dir: String,
    backup_path: String,
    passphrase: String,
) -> Result<RestoreResult> {
    let passphrase = zeroize::Zeroizing::new(passphrase);
    Ok(app_core::import_backup(&data_dir, &backup_path, &passphrase)?.into())
}

/// A saved network/identity profile (see `app_core::Profile`).
pub struct Profile {
    pub id: String,
    pub label: String,
    pub data_dir: String,
    pub active: bool,
    pub node_id: Option<String>,
    pub device_name: Option<String>,
    pub network_name: Option<String>,
}

impl From<app_core::Profile> for Profile {
    fn from(p: app_core::Profile) -> Self {
        Self {
            id: p.id,
            label: p.label,
            data_dir: p.data_dir,
            active: p.active,
            node_id: p.node_id,
            device_name: p.device_name,
            network_name: p.network_name,
        }
    }
}

/// List all saved profiles under `root_dir` (zero-migration upgrade for legacy `node/`).
pub fn list_profiles(root_dir: String) -> Result<Vec<Profile>> {
    Ok(app_core::list_profiles(&root_dir)?
        .into_iter()
        .map(Into::into)
        .collect())
}

/// Register a new profile slot under `root_dir`.
pub fn create_profile(root_dir: String, label: String) -> Result<Profile> {
    Ok(app_core::create_profile(&root_dir, &label)?.into())
}

/// Mark profile `id` as active.
pub fn set_active_profile(root_dir: String, id: String) -> Result<Profile> {
    Ok(app_core::set_active_profile(&root_dir, &id)?.into())
}

/// Rename profile `id`'s display label.
pub fn rename_profile(root_dir: String, id: String, label: String) -> Result<Profile> {
    Ok(app_core::rename_profile(&root_dir, &id, &label)?.into())
}

/// Update cached device/network display metadata for profile `id`.
pub fn update_profile_meta(
    root_dir: String,
    id: String,
    device_name: Option<String>,
    network_name: Option<String>,
) -> Result<()> {
    Ok(app_core::update_profile_meta(
        &root_dir,
        &id,
        device_name.as_deref(),
        network_name.as_deref(),
    )?)
}

/// Discard a restore slot only while its data directory is absent.
pub fn discard_unused_profile(root_dir: String, id: String) -> Result<()> {
    Ok(app_core::discard_unused_profile(&root_dir, &id)?)
}

/// Delete profile `id` and its local directory (refused while running).
pub fn delete_profile(root_dir: String, id: String) -> Result<Option<Profile>> {
    Ok(app_core::delete_profile(&root_dir, &id)?.map(Into::into))
}

// ---- Zero-plaintext media playback & export (spec/vault.md §4.3) ------------

/// Decrypt a cached photo or voice-note attachment into memory.
pub fn read_attachment_bytes(conv: String, sender: String, message_id: String) -> Result<Vec<u8>> {
    Ok(app_core::read_attachment_bytes(
        &conv,
        &sender,
        &message_id,
    )?)
}

/// Return the playback target for a cached video (authenticated loopback HTTP
/// Range URL when vault is active, or file path in plaintext mode).
pub fn video_stream_url(conv: String, sender: String, message_id: String) -> Result<String> {
    Ok(app_core::video_stream_url(&conv, &sender, &message_id)?)
}

/// Return the playback target for a cached voice note (authenticated loopback
/// HTTP Range URL serving `.wav` or `.ogg` when vault is active so zero
/// plaintext hits disk, or local file path in plaintext mode).
pub fn audio_stream_url(
    conv: String,
    sender: String,
    message_id: String,
    decode_wav: bool,
) -> Result<String> {
    Ok(app_core::audio_stream_url(
        &conv,
        &sender,
        &message_id,
        decode_wav,
    )?)
}

/// Materialize a temporary decrypted file strictly for explicit Share / Save
/// (swept on startup and Cold Lock).
pub fn export_attachment_for_share(
    conv: String,
    sender: String,
    message_id: String,
) -> Result<String> {
    Ok(app_core::export_attachment_for_share(
        &conv,
        &sender,
        &message_id,
    )?)
}

// ---- Encrypted backup restore (spec/vault.md §6) ----------------------------

pub fn import_backup_encrypted(
    data_dir: String,
    backup_path: String,
    passphrase: String,
    vault_id_hex: String,
    key_alias: String,
    os_blob: Vec<u8>,
    kek: Vec<u8>,
) -> Result<RestoreResult> {
    let passphrase = zeroize::Zeroizing::new(passphrase);
    let kek = zeroize::Zeroizing::new(kek);
    Ok(app_core::import_backup_encrypted(
        &data_dir,
        &backup_path,
        &passphrase,
        &vault_id_hex,
        &key_alias,
        os_blob,
        &kek,
    )?
    .into())
}

// ---- Local Vault & App Lock API (spec/vault.md) -----------------------------

pub enum VaultPasscodeKind {
    None,
    Pin,
    Passphrase,
}

impl From<app_core::VaultPasscodeKind> for VaultPasscodeKind {
    fn from(k: app_core::VaultPasscodeKind) -> Self {
        match k {
            app_core::VaultPasscodeKind::None => Self::None,
            app_core::VaultPasscodeKind::Pin => Self::Pin,
            app_core::VaultPasscodeKind::Passphrase => Self::Passphrase,
        }
    }
}

impl From<VaultPasscodeKind> for app_core::VaultPasscodeKind {
    fn from(k: VaultPasscodeKind) -> Self {
        match k {
            VaultPasscodeKind::None => Self::None,
            VaultPasscodeKind::Pin => Self::Pin,
            VaultPasscodeKind::Passphrase => Self::Passphrase,
        }
    }
}

pub struct VaultLockPolicy {
    pub timeout_s: u32,
    pub hide_in_switcher: bool,
    pub passcode_kind: VaultPasscodeKind,
    pub wipe_after_failures: Option<u8>,
}

impl From<app_core::VaultLockPolicy> for VaultLockPolicy {
    fn from(p: app_core::VaultLockPolicy) -> Self {
        Self {
            timeout_s: p.timeout_s,
            hide_in_switcher: p.hide_in_switcher,
            passcode_kind: p.passcode_kind.into(),
            wipe_after_failures: p.wipe_after_failures,
        }
    }
}

pub enum VaultState {
    Uninit,
    LegacyPlaintext,
    NeedsDeviceUnlock,
    NeedsPasscodeUnlock,
}

impl From<app_core::VaultState> for VaultState {
    fn from(s: app_core::VaultState) -> Self {
        match s {
            app_core::VaultState::Uninit => Self::Uninit,
            app_core::VaultState::LegacyPlaintext => Self::LegacyPlaintext,
            app_core::VaultState::NeedsDeviceUnlock => Self::NeedsDeviceUnlock,
            app_core::VaultState::NeedsPasscodeUnlock => Self::NeedsPasscodeUnlock,
        }
    }
}

pub struct VaultOsSlot {
    pub key_alias: String,
    pub os_blob: Vec<u8>,
}

impl From<app_core::VaultOsSlot> for VaultOsSlot {
    fn from(s: app_core::VaultOsSlot) -> Self {
        Self {
            key_alias: s.key_alias,
            os_blob: s.os_blob,
        }
    }
}

pub struct VaultInspect {
    pub state: VaultState,
    pub vault_id_hex: Option<String>,
    pub policy: Option<VaultLockPolicy>,
    pub has_biometric: bool,
    pub device_slot: Option<VaultOsSlot>,
    pub biometric_slot: Option<VaultOsSlot>,
    pub consecutive_failures: u32,
    pub remaining_lockout_s: u64,
}

impl From<app_core::VaultInspect> for VaultInspect {
    fn from(v: app_core::VaultInspect) -> Self {
        Self {
            state: v.state.into(),
            vault_id_hex: v.vault_id_hex,
            policy: v.policy.map(Into::into),
            has_biometric: v.has_biometric,
            device_slot: v.device_slot.map(Into::into),
            biometric_slot: v.biometric_slot.map(Into::into),
            consecutive_failures: v.consecutive_failures,
            remaining_lockout_s: v.remaining_lockout_s,
        }
    }
}

pub struct VaultActiveInfo {
    pub encrypted: bool,
    pub vault_id_hex: Option<String>,
    pub policy: VaultLockPolicy,
    pub has_passcode: bool,
    pub has_biometric: bool,
}

impl From<app_core::VaultActiveInfo> for VaultActiveInfo {
    fn from(v: app_core::VaultActiveInfo) -> Self {
        Self {
            encrypted: v.encrypted,
            vault_id_hex: v.vault_id_hex,
            policy: v.policy.into(),
            has_passcode: v.has_passcode,
            has_biometric: v.has_biometric,
        }
    }
}

pub struct VaultUnlocked {
    pub me: Me,
    pub info: VaultActiveInfo,
}

impl From<app_core::VaultUnlocked> for VaultUnlocked {
    fn from(u: app_core::VaultUnlocked) -> Self {
        Self {
            me: Me {
                id: u.me.id,
                name: u.me.name,
            },
            info: u.info.into(),
        }
    }
}

pub enum PasscodeUnlockOutcome {
    Unlocked,
    WrongPasscode,
    LockedOut,
    Wiped,
}

impl From<app_core::PasscodeUnlockOutcome> for PasscodeUnlockOutcome {
    fn from(o: app_core::PasscodeUnlockOutcome) -> Self {
        match o {
            app_core::PasscodeUnlockOutcome::Unlocked => Self::Unlocked,
            app_core::PasscodeUnlockOutcome::WrongPasscode => Self::WrongPasscode,
            app_core::PasscodeUnlockOutcome::LockedOut => Self::LockedOut,
            app_core::PasscodeUnlockOutcome::Wiped => Self::Wiped,
        }
    }
}

pub struct VaultPasscodeUnlockResult {
    pub outcome: PasscodeUnlockOutcome,
    pub me: Option<Me>,
    pub info: Option<VaultActiveInfo>,
    pub consecutive_failures: u32,
    pub lockout_remaining_s: u64,
    pub attempts_until_wipe: Option<u32>,
    pub delete_os_key_aliases: Vec<String>,
}

impl From<app_core::VaultPasscodeUnlockResult> for VaultPasscodeUnlockResult {
    fn from(r: app_core::VaultPasscodeUnlockResult) -> Self {
        Self {
            outcome: r.outcome.into(),
            me: r.me.map(|m| Me {
                id: m.id,
                name: m.name,
            }),
            info: r.info.map(Into::into),
            consecutive_failures: r.consecutive_failures,
            lockout_remaining_s: r.lockout_remaining_s,
            attempts_until_wipe: r.attempts_until_wipe,
            delete_os_key_aliases: r.delete_os_key_aliases,
        }
    }
}

pub struct VaultSlotChangeResult {
    pub info: VaultActiveInfo,
    pub delete_os_key_alias: Option<String>,
}

impl From<app_core::VaultSlotChangeResult> for VaultSlotChangeResult {
    fn from(r: app_core::VaultSlotChangeResult) -> Self {
        Self {
            info: r.info.into(),
            delete_os_key_alias: r.delete_os_key_alias,
        }
    }
}

pub fn vault_inspect(data_dir: String) -> Result<VaultInspect> {
    Ok(app_core::vault_inspect(&data_dir)?.into())
}

pub fn vault_sweep_locked(data_dir: String) -> Result<()> {
    Ok(app_core::vault_sweep_locked(&data_dir)?)
}

pub fn vault_file_key_create(root_dir: String, key_alias: String) -> Result<Vec<u8>> {
    Ok(app_core::vault_file_key_create(&root_dir, &key_alias)?)
}

pub fn vault_file_key_open(root_dir: String, key_alias: String) -> Result<Vec<u8>> {
    Ok(app_core::vault_file_key_open(&root_dir, &key_alias)?)
}

pub fn vault_file_key_delete(root_dir: String, key_alias: String) -> Result<()> {
    Ok(app_core::vault_file_key_delete(&root_dir, &key_alias)?)
}

pub fn vault_init_or_migrate_device(
    data_dir: String,
    name: String,
    vault_id_hex: String,
    key_alias: String,
    os_blob: Vec<u8>,
    kek: Vec<u8>,
) -> Result<VaultUnlocked> {
    let kek = zeroize::Zeroizing::new(kek);
    Ok(app_core::vault_init_or_migrate_device(
        &data_dir,
        &name,
        &vault_id_hex,
        &key_alias,
        os_blob,
        &kek,
    )?
    .into())
}

pub fn vault_unlock_with_os_key(
    data_dir: String,
    name: String,
    is_biometric: bool,
    kek: Vec<u8>,
) -> Result<VaultUnlocked> {
    let kek = zeroize::Zeroizing::new(kek);
    Ok(app_core::vault_unlock_with_os_key(&data_dir, &name, is_biometric, &kek)?.into())
}

pub fn vault_unlock_with_passcode(
    root_dir: String,
    data_dir: String,
    name: String,
    passcode: String,
) -> Result<VaultPasscodeUnlockResult> {
    let passcode = zeroize::Zeroizing::new(passcode);
    Ok(app_core::vault_unlock_with_passcode(&root_dir, &data_dir, &name, &passcode)?.into())
}

pub fn vault_active_info() -> Result<VaultActiveInfo> {
    Ok(app_core::vault_active_info()?.into())
}

pub fn vault_verify_current_passcode(passcode: String) -> Result<bool> {
    let passcode = zeroize::Zeroizing::new(passcode);
    Ok(app_core::vault_verify_current_passcode(&passcode)?)
}

pub fn vault_enable_passcode(
    passcode: String,
    kind: VaultPasscodeKind,
    timeout_s: u32,
    hide_in_switcher: bool,
    wipe_after_failures: Option<u8>,
) -> Result<VaultSlotChangeResult> {
    let passcode = zeroize::Zeroizing::new(passcode);
    Ok(app_core::vault_enable_passcode(
        &passcode,
        kind.into(),
        timeout_s,
        hide_in_switcher,
        wipe_after_failures,
    )?
    .into())
}

pub fn vault_change_passcode(
    current_passcode: String,
    new_passcode: String,
    new_kind: VaultPasscodeKind,
) -> Result<VaultActiveInfo> {
    let current_passcode = zeroize::Zeroizing::new(current_passcode);
    let new_passcode = zeroize::Zeroizing::new(new_passcode);
    Ok(app_core::vault_change_passcode(&current_passcode, &new_passcode, new_kind.into())?.into())
}

pub fn vault_commit_disable_passcode(
    current_passcode: String,
    key_alias: String,
    os_blob: Vec<u8>,
    kek: Vec<u8>,
) -> Result<VaultSlotChangeResult> {
    let current_passcode = zeroize::Zeroizing::new(current_passcode);
    let kek = zeroize::Zeroizing::new(kek);
    Ok(
        app_core::vault_commit_disable_passcode(&current_passcode, &key_alias, os_blob, &kek)?
            .into(),
    )
}

pub fn vault_commit_biometric_slot(
    key_alias: String,
    os_blob: Vec<u8>,
    kek: Vec<u8>,
) -> Result<VaultSlotChangeResult> {
    let kek = zeroize::Zeroizing::new(kek);
    Ok(app_core::vault_commit_biometric_slot(&key_alias, os_blob, &kek)?.into())
}

pub fn vault_disable_biometric() -> Result<VaultSlotChangeResult> {
    Ok(app_core::vault_disable_biometric()?.into())
}

pub fn vault_update_policy(
    timeout_s: u32,
    hide_in_switcher: bool,
    wipe_after_failures: Option<u8>,
) -> Result<VaultActiveInfo> {
    Ok(app_core::vault_update_policy(timeout_s, hide_in_switcher, wipe_after_failures)?.into())
}

pub fn vault_profile_os_aliases(root_dir: String, data_dir: String) -> Vec<String> {
    app_core::vault_profile_os_aliases(&root_dir, &data_dir)
}

pub fn vault_wipe_dir(root_dir: String, data_dir: String) -> Result<Vec<String>> {
    Ok(app_core::vault_wipe_dir(&root_dir, &data_dir)?)
}

pub fn set_push_registration(push_url: String, auth_token: String) -> Result<()> {
    Ok(app_core::set_push_registration(push_url, auth_token)?)
}

pub fn clear_push_registration() -> Result<()> {
    Ok(app_core::clear_push_registration()?)
}

pub fn set_quic_suspended(suspended: bool) -> Result<()> {
    Ok(app_core::set_quic_suspended(suspended)?)
}

pub fn push_synced() -> bool {
    app_core::push_synced()
}
