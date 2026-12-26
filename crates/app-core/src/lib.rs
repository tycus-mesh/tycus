//! The node and the MLS chat inside an application's process: the facade a
//! UI binds to (design: `results/app_mvp.md`).
//!
//! - **One active node per process** ([`start`], stopped cleanly via [`stop`]).
//!   The node runs on its own thread ([`node::daemon::spawn`]); the chat
//!   reaches it over an in-process socket pair (spec/app.md §7). Stopping
//!   tears down the chat thread, radio streams, storage handles, and node
//!   clock so another node (or the same directory) can be started in the
//!   same process.
//! - **One chat thread** owns the chat state and its connection. UI calls
//!   run on it at once, in order; between them, and at least every 250 ms,
//!   it syncs the inbox and sends held and retried actions. Reads announce
//!   no change; actions and inbox activity do.
//! - **Plain types:** ids are lowercase hex; the UI asks again after a
//!   change ([`on_change`]).
//! - **Interfaces** are the `interface` lines of the node's configuration
//!   ([`interfaces`]), one per saved interface (results/saved_interfaces.md).
//!   The node is created with one QUIC interface. A radio is an RNode the
//!   application reaches itself (BLE, USB-OTG), carried as a byte stream to
//!   a `lora app` interface of its own (spec/app.md §8; [`radio_attach`]),
//!   whose line names the device it is bound to. Adding, changing or
//!   removing one rewrites the configuration and applies at once
//!   ([`interface_add`]).

mod media;
mod media_server;
mod profiles;
mod vault;

use media::ScopedAttachmentKey;

pub use media::{
    Attachment, AutoDownloadPolicy, MediaCacheStats, MediaKind, MediaTransfer, MediaTransferState,
};
pub use profiles::{
    Profile, create_profile, list_profiles, rename_profile, set_active_profile, update_profile_meta,
};
pub use vault::{
    PasscodeUnlockOutcome, VaultActiveInfo, VaultInspect, VaultLockPolicy, VaultOsSlot,
    VaultPasscodeKind, VaultPasscodeUnlockResult, VaultSlotChangeResult, VaultState, VaultUnlocked,
};

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use data_encoding::HEXLOWER;
use identity::NodeKey;
use mesh_core::{GroupTag, NodeId};
use node::app::Client;
use node::app::{DeliveryMeta, DeliveryTransport as NodeDeliveryTransport};
use node::chat::envelope::Offer;
use node::chat::{Chat, Delivery, GroupType, Line, StitchedLine};
use node::config::{
    Interface, InterfaceId, LoraDevice, LoraInterface, NodeConfig, RadioOverrides,
    random_free_addr, unhex16,
};
use node::daemon::{self, Embedded, Paths};
use node::invite::{DUTY_UNIT, Token};

/// The application name the chat uses on its node (and the node's unicast
/// receiver, for Knock and Welcome envelopes).
const CHAT: &str = "chat";
/// How often the idle chat thread makes an inbox pass: the most a delivery
/// waits before the UI hears of it.
const TICK: Duration = Duration::from_millis(250);
/// Fallback periodic notification so a UI still sees time-based state
/// transitions (such as retries reaching their last attempt). Link, route,
/// enrollment, and radio status changes notify within [`TICK`].
const HEARTBEAT: Duration = Duration::from_secs(10);
/// Backoff bounds after a failed inbox pass (a delivery that can't be
/// handled now stays in the inbox; it is tried again, not spun on).
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Backoff bounds for automatic push registration re-sync retries.
const PUSH_BACKOFF_MIN: Duration = Duration::from_secs(5);
const PUSH_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Hard cap for best-effort `Unregister` during Cold Lock (`stop()`), after
/// vault keys and media secrets have already been zeroized.
const PUSH_STOP_TIMEOUT: Duration = Duration::from_millis(1500);
/// How long a shared conversation offer stays valid (24 hours).
const OFFER_TTL_S: u32 = 86_400;
/// How long `join` waits for the link to the issuer.
const JOIN_WAIT: Duration = Duration::from_secs(30);
/// The log file is started afresh beyond this size (one previous kept).
#[cfg(any(target_os = "android", target_os = "ios"))]
const LOG_MAX: u64 = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Me {
    pub id: String,
    pub name: String,
}

/// Shared group avatar (spec/mls.md §4): an emoji or curated icon with an
/// optional palette color (`0` = auto).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupAvatar {
    pub color: u8,
    pub emoji: Option<String>,
    pub icon: Option<u8>,
}

impl GroupAvatar {
    fn from_node(a: node::chat::GroupAvatar) -> Option<Self> {
        match a {
            node::chat::GroupAvatar::None => None,
            node::chat::GroupAvatar::Emoji { color, emoji } => Some(Self {
                color,
                emoji: Some(emoji),
                icon: None,
            }),
            node::chat::GroupAvatar::Icon { color, icon } => Some(Self {
                color,
                emoji: None,
                icon: Some(icon),
            }),
        }
    }

    fn to_node(a: Option<Self>) -> Result<node::chat::GroupAvatar> {
        let out = match a {
            None => node::chat::GroupAvatar::None,
            Some(Self {
                emoji: Some(_),
                icon: Some(_),
                ..
            }) => bail!("group avatar cannot set both emoji and icon"),
            Some(Self {
                color,
                emoji: Some(emoji),
                icon: None,
            }) => node::chat::GroupAvatar::Emoji {
                color,
                emoji: emoji.trim().to_owned(),
            },
            Some(Self {
                color,
                emoji: None,
                icon: Some(icon),
            }) => {
                if color == 0 && icon == 0 {
                    node::chat::GroupAvatar::None
                } else {
                    node::chat::GroupAvatar::Icon { color, icon }
                }
            }
            Some(Self {
                color,
                emoji: None,
                icon: None,
            }) => {
                if color == 0 {
                    node::chat::GroupAvatar::None
                } else {
                    node::chat::GroupAvatar::Icon { color, icon: 0 }
                }
            }
        };
        out.validate()?;
        Ok(out)
    }
}

/// Per-member activity metadata inside a conversation (for spotting stale or
/// duplicate members on rosters).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberInfo {
    pub id: String,
    /// Unix seconds when this member last sent a message in this conversation,
    /// if any.
    pub last_active_s: Option<i64>,
    /// MLS epoch in which this member joined/rejoined (known on the admin's
    /// device; `None` for the admin itself or on non-admin devices).
    pub joined_epoch: Option<u64>,
}

/// An incoming advisory migration notice for a conversation (spec/mls.md §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingMigration {
    /// Replacement conversation tag (hex).
    pub new_tag: String,
    /// Node ID (hex) administering `new_tag`.
    pub new_admin: String,
    /// Node ID (hex) of the member who sent this notice.
    pub from_node: String,
    /// True when `from_node` is the current admin of the old conversation.
    pub from_admin: bool,
    /// Wire reason (`0` = admin handoff, `1` = admin lost, `2` = backup restore).
    pub reason: u8,
    /// Local Unix seconds when this notice was received.
    pub received_at_s: i64,
    /// Whether the replacement is a post-quantum group (spec/mls.md §1).
    pub post_quantum: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    pub id: String,
    pub name: String,
    pub avatar: Option<GroupAvatar>,
    pub admin: String,
    pub is_admin: bool,
    pub has_mailbox: bool,
    /// Current mailboxes serving this conversation, in priority order (32-hex node IDs).
    pub mailboxes: Vec<String>,
    /// Active listed mailboxes not yet confirmed by a `JoinAck` or `Stored` ack
    /// (admin only on open conversations; empty otherwise; 32-hex node IDs).
    pub unconfirmed_mailboxes: Vec<String>,
    /// Mailboxes automatically removed after refusing `Join` as full until
    /// dismissed or re-added (admin only on open conversations; empty otherwise;
    /// 32-hex node IDs).
    pub full_refused_mailboxes: Vec<String>,
    pub members: Vec<String>,
    pub member_info: Vec<MemberInfo>,
    pub closed: bool,
    /// Missed a commit for good: offer [`rejoin`].
    pub out_of_sync: bool,
    /// Rejoin `Knock` already in flight (e.g. after backup restore or manual
    /// [`rejoin`]); waiting for the admin's fresh `Welcome`.
    pub rejoining: bool,
    /// Asked to leave; waiting for the admin's commit.
    pub leaving: bool,
    /// Own messages waiting for an ack, and those that got none.
    pub unacked: u32,
    pub not_delivered: u32,
    /// Others' messages since the user last read it ([`mark_read`]).
    pub unread: u32,
    /// Its latest message, for a preview; none before the first.
    pub last: Option<LastMessage>,
    /// Superseded ancestor conversation tag (hex), if this conversation replaced
    /// an earlier group via re-home.
    pub replaces_tag: Option<String>,
    /// All superseded ancestor tags (hex) in this conversation's re-home chain,
    /// ordered newest-to-oldest (bounded to 16 hops).
    pub ancestor_tags: Vec<String>,
    /// Undismissed incoming migration notices for this conversation.
    pub pending_migrations: Vec<PendingMigration>,
    /// Old-roster members invited via an active re-home offer who have not yet
    /// moved over to this conversation.
    pub pending_rehome_members: Vec<String>,
    /// Unix seconds of the last completed PCS leaf-key rotation (or join/create).
    pub last_pcs_at_s: i64,
    /// Whether this member currently has an uncommitted `UpdateProposal` pending
    /// in the current epoch.
    pub pcs_pending: bool,
    /// Whether this is a post-quantum group (spec/mls.md §1).
    pub post_quantum: bool,
}

/// A conversation this device asked to join or rejoin, waiting for its admin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingJoin {
    /// The conversation's tag (hex).
    pub id: String,
    pub admin: String,
    /// The admin answered that the group is full (spec/mls.md §5).
    pub group_full: bool,
}

/// A conversation's latest message, shortened for a list preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastMessage {
    pub from: String,
    pub mine: bool,
    /// Its first [`PREVIEW_CHARS`] characters, and `…` if there were more.
    pub text: String,
    /// As [`Message::at_s`].
    pub at_s: i64,
}

/// The characters of a message a [`LastMessage`] keeps.
pub const PREVIEW_CHARS: usize = 100;

/// Link transport over which a live delivery arrived at this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryTransport {
    Quic,
    Lora,
}

/// How an incoming message reached this device (diagnostic/informational).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageMeta {
    Live {
        /// Relay hops recorded in the `net` v5 header (`0` = direct from source).
        hops: u8,
        /// Transit holding time from the `net` v5 header, in milliseconds.
        age_ms: u32,
        /// Immediate neighbor node ID (hex) that delivered it to this device.
        via: String,
        transport: DeliveryTransport,
        /// Last-hop LoRa RSSI in dBm, if reported.
        rssi_dbm: Option<i16>,
        /// Last-hop LoRa SNR in quarter-dB (`snr_db = snr_qdb / 4.0`), if reported.
        snr_qdb: Option<i8>,
    },
    Mailbox {
        /// Mailbox node ID (hex) that served the `Batch`.
        mailbox: String,
    },
}

/// An active emoji reaction attached to a [`Message`] (spec/mls.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reaction {
    /// Reactor's node id (hex).
    pub from: String,
    pub mine: bool,
    pub emoji: String,
    /// When this device stored it, in Unix seconds by its own clock.
    pub at_s: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub from: String,
    pub mine: bool,
    /// The message id, for [`retry`].
    pub id: String,
    pub text: String,
    /// Media attachment metadata when this message carries a `Plain::Attachment`
    /// (spec/media.md §3). `text` holds the optional caption.
    pub attachment: Option<Attachment>,
    /// When this device sent it, or received it, in Unix seconds by this
    /// device's clock (not the sender's).
    pub at_s: i64,
    /// Own messages: `sent`, `pending`, `delivered`, `stored` or
    /// `not_delivered`. None for others' messages.
    pub delivery: Option<String>,
    /// Own messages: how many send attempts have been made. None for others.
    pub attempts: Option<u32>,
    /// Others' messages: how the delivery reached this device, when recorded.
    pub meta: Option<MessageMeta>,
    /// Conversation tag (hex) that owns this row (`conv` itself, or a locally
    /// superseded ancestor when stitched across a group re-home).
    pub origin_tag: String,
    /// When `Some`, a quiet system divider rather than a user message (e.g.
    /// `"moved"` at a re-home boundary; `from` names the new admin).
    pub system_divider: Option<String>,
    /// Active emoji reactions on this message, ordered chronologically by receipt.
    pub reactions: Vec<Reaction>,
}

/// What kind of failure an error is, for the UI to say plainly; its text
/// still gives the details ([`error_kind`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// The node isn't started ([`start`]).
    NotStarted,
    /// This node hasn't joined a network yet (or the one it joined has no
    /// radio medium, for a radio).
    NotJoined,
    /// An invitation or conversation offer that doesn't decode: mangled
    /// or cut short in copying.
    InvalidInvitation,
    /// Enrolled, but the link to the issuer didn't come up in time.
    IssuerUnreachable,
    /// Writing `vault.meta` failed after or during commit. The node has been
    /// stopped; the caller must re-inspect disk and start again from what
    /// landed.
    CommitUncertain,
    /// Anything else: the text says what.
    Other,
}

/// An error of a known [`ErrorKind`]; its text is the message.
#[derive(Debug)]
struct Kinded {
    kind: ErrorKind,
    message: String,
}

impl std::fmt::Display for Kinded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Kinded {}

fn kinded(kind: ErrorKind, message: impl std::fmt::Display) -> anyhow::Error {
    Kinded {
        kind,
        message: message.to_string(),
    }
    .into()
}

/// The kind of an error this crate's functions return: the first kind
/// in its chain of causes, or [`ErrorKind::Other`].
pub fn error_kind(e: &anyhow::Error) -> ErrorKind {
    e.chain()
        .find_map(|c| c.downcast_ref::<Kinded>())
        .map_or(ErrorKind::Other, |k| k.kind)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub up: bool,
}

/// A chat member's self-asserted display name (spec/mls.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberName {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The node that issued this node's credential, and serves as the
    /// mailbox of the conversations this node creates.
    pub issuer: Option<String>,
    /// The next hop of this node's route to the issuer, if it has one
    /// (spec/net.md, Routing). A neighbor with a link up is a route to
    /// itself, so this is the issuer when its link is up.
    pub issuer_route: Option<String>,
    /// Whether this device has authority to invite standard nodes onto the
    /// network (origination node or `MAY_ADD` network admin, spec/enroll.md §1).
    pub can_invite: bool,
    pub links_up: Vec<String>,
    /// Errors of actions the node refused, still waiting to go out.
    pub held: Vec<String>,
    /// The last inbox pass's error, while it keeps failing.
    pub sync_error: Option<String>,
    /// Deliveries the chat dropped as unprocessable, with reasons.
    pub dropped: Vec<String>,
    /// Each interface's state, in configuration order.
    pub interfaces: Vec<InterfaceStatus>,
}

/// An interface's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceStatus {
    pub name: String,
    pub state: InterfaceState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InterfaceState {
    /// The peers whose links on it are up.
    Quic { links_up: Vec<String> },
    /// A radio (spec/link.md, Stopping and starting an interface).
    Radio {
        /// Not turned off.
        on: bool,
        /// Started: a stream is attached and the RNode on it configured.
        running: bool,
        /// Its boot epoch while running.
        boot: Option<u16>,
        /// The neighbors whose binding on it is up: its link to them is
        /// up, as in [`peers`]. A down binding, kept until silence or a
        /// revocation drops it, isn't listed (spec/net.md, LinkHello,
        /// "Liveness").
        neighbors: Vec<String>,
        /// Other nodes heard using its address (spec/link.md, Address
        /// collisions): change the address ([`interface_set`]).
        collisions: Vec<Collision>,
        /// Why the node's last try to start it failed (the RNode didn't
        /// answer, or refused the configuration), since it last started.
        last_error: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collision {
    pub node: String,
    /// How many of its LinkHellos were heard at this node's address.
    pub hellos: u64,
}

/// Radio parameters (spec/enroll.md §4, Radio parameters).
#[derive(Clone, Debug, PartialEq)]
pub struct RadioParams {
    pub frequency_hz: u32,
    pub bandwidth_hz: u32,
    pub spreading_factor: u8,
    /// 5 to 8, meaning 4/5 to 4/8.
    pub coding_rate: u8,
    /// The fraction of time a transmitter may be on.
    pub duty: f64,
}

/// A radio medium this node holds (spec/enroll.md §4, Radio media): what
/// every radio on it is set to, unless it overrides them.
#[derive(Clone, Debug, PartialEq)]
pub struct Medium {
    pub name: String,
    pub frequency_hz: u32,
    pub bandwidth_hz: u32,
    pub spreading_factor: u8,
    /// 5 to 8, meaning 4/5 to 4/8.
    pub coding_rate: u8,
    /// The fraction of time a transmitter may be on.
    pub duty: f64,
}

/// How the application reaches an RNode: the first part of a `lora app`
/// interface's binding (`ble:<id>`, `usb:<vid>:<pid>[:<serial>]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Ble,
    Usb,
}

impl Transport {
    fn prefix(self) -> &'static str {
        match self {
            Transport::Ble => "ble",
            Transport::Usb => "usb",
        }
    }
}

/// A saved interface, as its configuration line says.
#[derive(Clone, Debug, PartialEq)]
pub struct InterfaceConfig {
    pub name: String,
    pub kind: InterfaceKind,
}

#[derive(Clone, Debug, PartialEq)]
pub enum InterfaceKind {
    /// Where it listens, and its cost as a path.
    Quic { listen: String, cost: u32 },
    /// An RNode the application reaches.
    Rnode {
        transport: Transport,
        /// The device it is bound to: the platform's id for Bluetooth,
        /// `<vid>:<pid>[:<serial>]` for USB.
        device: String,
        /// Not turned off.
        on: bool,
        /// Its medium, as provisioned.
        medium: Medium,
        /// Its radio parameters: the medium's, but for those it
        /// overrides.
        params: RadioParams,
        /// Some parameter differs from the medium's.
        overridden: bool,
        /// Transmit power, dBm.
        txp: u8,
        /// Its address on the medium.
        addr: u16,
    },
}

/// What [`interface_set`] sets a radio interface to.
#[derive(Clone, Debug, PartialEq)]
pub struct InterfaceSettings {
    pub txp: u8,
    pub addr: u16,
    /// A medium the node holds.
    pub medium: String,
    /// Its radio parameters: each one that differs from the medium's is
    /// kept as an override (spec/enroll.md §4, Overrides); the medium's
    /// own resets them.
    pub params: RadioParams,
    pub on: bool,
}

/// A UI call on the chat thread; returns whether it may have changed what
/// the UI shows (reads don't: announcing them would make every re-query
/// trigger the next).
type Cmd = Box<dyn FnOnce(&mut Chat<NodeKey>, &mut Client) -> bool + Send>;
type Listener = Box<dyn Fn() + Send + Sync>;

struct App {
    data: PathBuf,
    me: Me,
    /// Current display name from `chat.db`, updated by [`set_name`].
    display_name: Mutex<String>,
    /// Channel to the chat thread; cleared by [`stop`] to wake and end it.
    cmds: Mutex<Option<Sender<Cmd>>>,
    /// Join handle for the chat thread, joined by [`stop`].
    chat_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Channel to the dedicated push-sync worker thread (keeps blocking
    /// `msg-push/1` RPCs off the chat `run_loop`).
    push_cmds: Mutex<Option<Sender<PushCmd>>>,
    /// Join handle for the push-sync worker thread, joined by [`stop`].
    push_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    shared: Arc<Shared>,
    node: Embedded,
    /// The stream attached to each radio interface, by name
    /// ([`radio_attach`]).
    attached: Mutex<BTreeMap<String, Attached>>,
    /// Held while the configuration is read, changed and applied.
    conf: Mutex<()>,
    /// Bounded 512 MiB LRU cache of local media files (encrypted when vault active).
    cache: Arc<media::MediaCache>,
    /// Authenticated loopback HTTP Range server for encrypted media playback.
    media_server: Option<media_server::MediaStreamServer>,
    /// Whether this session was opened with an encrypted local vault.
    vault_encrypted: bool,
    /// Unlocked vault material (zeroized on Cold Lock / `stop`).
    vault: Mutex<Option<vault::ActiveVault>>,
    /// Volatile in-memory transfer progress for uploads and downloads.
    transfers: media::TransferTracker,
}

impl App {
    fn current_me(&self) -> Me {
        Me {
            id: self.me.id.clone(),
            name: self.display_name.lock().expect("display_name").clone(),
        }
    }
}

/// The application's ends of an attached radio stream: the writer for the
/// RNode's bytes, and the flag that ends the thread passing on the bytes
/// it is sent (which holds the reader).
struct Attached {
    writer: rnode::PipeWriter,
    stop: Arc<AtomicBool>,
}

impl Drop for Attached {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Messages sent to the dedicated `push-sync` worker thread so blocking
/// `msg-push/1` network RPCs never stall the chat `run_loop` or Cold Lock.
enum PushCmd {
    Set {
        url: String,
        token: String,
        tags: Vec<GroupTag>,
        reply: mpsc::SyncSender<Result<()>>,
    },
    TagsChanged(Vec<GroupTag>),
    StatusChanged {
        tags: Vec<GroupTag>,
    },
    Clear {
        reply: mpsc::SyncSender<()>,
    },
    Stop,
}

/// Minimal IPC surface used by the push-sync worker (implemented by `Client`
/// in production and a mock in unit tests).
trait PushTransport {
    fn issuer_is_up(&mut self) -> Result<bool>;
    fn push_register(&mut self, url: String, token: String, tags: Vec<GroupTag>) -> Result<()>;
    fn push_unregister(&mut self) -> Result<()>;
}

impl PushTransport for Client {
    fn issuer_is_up(&mut self) -> Result<bool> {
        issuer_is_up(self)
    }

    fn push_register(&mut self, url: String, token: String, tags: Vec<GroupTag>) -> Result<()> {
        Client::push_register(self, None, url, token, tags)
    }

    fn push_unregister(&mut self) -> Result<()> {
        Client::push_unregister(self, None)
    }
}

/// Pure state machine owned exclusively by the `push-sync` worker thread.
#[derive(Default)]
struct PushWorkerState {
    /// Active in-memory registration `(push_url, auth_token)` (not persisted in Rust).
    desired: Option<(String, String)>,
    /// Latest known sorted open conversation tags.
    tags: Vec<GroupTag>,
    /// Last `(push_url, auth_token, sorted_tags)` successfully registered with the issuer.
    last_synced: Option<(String, String, Vec<GroupTag>)>,
    /// Last `(push_url, auth_token, sorted_tags)` attempted over `msg-push/1`.
    last_attempted: Option<(String, String, Vec<GroupTag>)>,
    /// Last observed `issuer_is_up` state (used to detect `false -> true` transitions).
    last_issuer_up: bool,
    /// Earliest instant to retry after a failed registration attempt (`None` when
    /// synced, idle, or offline so the worker blocks with 0 Hz polling).
    next_retry_at: Option<Instant>,
    /// Current exponential retry backoff.
    backoff: Duration,
}

impl PushWorkerState {
    fn clear(&mut self) {
        use zeroize::Zeroize as _;
        if let Some((_, mut tok)) = self.desired.take() {
            tok.zeroize();
        }
        if let Some((_, mut tok, _)) = self.last_synced.take() {
            tok.zeroize();
        }
        if let Some((_, mut tok, _)) = self.last_attempted.take() {
            tok.zeroize();
        }
        self.tags.clear();
        self.next_retry_at = None;
        self.backoff = Duration::ZERO;
    }

    fn current_tuple(&self) -> Option<(String, String, Vec<GroupTag>)> {
        let (url, token) = self.desired.as_ref()?;
        Some((url.clone(), token.clone(), self.tags.clone()))
    }

    fn is_synced(&self) -> bool {
        let Some((url, token)) = self.desired.as_ref() else {
            return true;
        };
        self.last_synced
            .as_ref()
            .is_some_and(|(u, t, ts)| u == url && t == token && ts == &self.tags)
    }

    /// Whether a registration is actively desired AND acknowledged by the
    /// issuer with the current open conversation tags.
    fn is_registered_and_synced(&self) -> bool {
        self.desired.is_some() && self.is_synced()
    }

    fn is_same_as_last_attempted(&self) -> bool {
        let Some((url, token)) = self.desired.as_ref() else {
            return false;
        };
        self.last_attempted
            .as_ref()
            .is_some_and(|(u, t, ts)| u == url && t == token && ts == &self.tags)
    }

    fn on_set(
        &mut self,
        transport: &mut impl PushTransport,
        url: String,
        token: String,
        tags: Vec<GroupTag>,
        now: Instant,
    ) -> Result<()> {
        use zeroize::Zeroize as _;
        if let Some((_, mut old_tok)) = self.desired.replace((url, token)) {
            old_tok.zeroize();
        }
        self.tags = tags;
        self.next_retry_at = None;
        self.backoff = Duration::ZERO;
        self.try_sync(transport, now, true)
    }

    fn on_tags_changed(
        &mut self,
        transport: &mut impl PushTransport,
        tags: Vec<GroupTag>,
        now: Instant,
    ) {
        self.tags = tags;
        if self.desired.is_none() || self.is_synced() {
            return;
        }
        // Do not bypass an active backoff timer unless `(url, token, tags)`
        // genuinely differs from the last attempted registration.
        if self.next_retry_at.is_some_and(|t| now < t) && self.is_same_as_last_attempted() {
            return;
        }
        let _ = self.try_sync(transport, now, false);
    }

    fn on_status_changed(
        &mut self,
        transport: &mut impl PushTransport,
        tags: Vec<GroupTag>,
        now: Instant,
    ) {
        self.tags = tags;
        if self.desired.is_none() || self.is_synced() {
            return;
        }
        let up = transport.issuer_is_up().unwrap_or(false);
        let came_up = up && !self.last_issuer_up;
        self.last_issuer_up = up;
        if !up {
            // Offline: cancel retry timer and sleep silently until status_seq advances again.
            self.next_retry_at = None;
            return;
        }
        if came_up {
            self.next_retry_at = None;
            let _ = self.try_sync_known_up(transport, now, false);
            return;
        }
        // Issuer was already up: only sync if not backed off, or if tags changed.
        if self.next_retry_at.is_some_and(|t| now < t) && self.is_same_as_last_attempted() {
            return;
        }
        let _ = self.try_sync_known_up(transport, now, false);
    }

    fn on_retry_due(&mut self, transport: &mut impl PushTransport, now: Instant) {
        self.next_retry_at = None;
        if self.desired.is_none() || self.is_synced() {
            return;
        }
        let _ = self.try_sync(transport, now, false);
    }

    fn on_clear(&mut self, transport: &mut impl PushTransport) {
        self.clear();
        if transport.issuer_is_up().unwrap_or(false) {
            let _ = transport.push_unregister();
        }
    }

    fn try_sync(
        &mut self,
        transport: &mut impl PushTransport,
        now: Instant,
        propagate_err: bool,
    ) -> Result<()> {
        if self.is_synced() {
            return Ok(());
        }
        let up = match transport.issuer_is_up() {
            Ok(up) => up,
            Err(e) => {
                self.last_issuer_up = false;
                self.next_retry_at = None;
                return if propagate_err { Err(e) } else { Ok(()) };
            }
        };
        self.last_issuer_up = up;
        if !up {
            // Stay silent (0 Hz) until status_seq signals the issuer link came up.
            self.next_retry_at = None;
            return Ok(());
        }
        self.try_sync_known_up(transport, now, propagate_err)
    }

    fn try_sync_known_up(
        &mut self,
        transport: &mut impl PushTransport,
        now: Instant,
        propagate_err: bool,
    ) -> Result<()> {
        let Some((url, token, tags)) = self.current_tuple() else {
            return Ok(());
        };
        self.last_attempted = Some((url.clone(), token.clone(), tags.clone()));
        match transport.push_register(url.clone(), token.clone(), tags.clone()) {
            Ok(()) => {
                self.last_synced = Some((url, token, tags));
                self.next_retry_at = None;
                self.backoff = Duration::ZERO;
                Ok(())
            }
            Err(e) => {
                self.backoff = (self.backoff * 2).clamp(PUSH_BACKOFF_MIN, PUSH_BACKOFF_MAX);
                self.next_retry_at = Some(now + self.backoff);
                if propagate_err { Err(e) } else { Ok(()) }
            }
        }
    }
}

impl Drop for PushWorkerState {
    fn drop(&mut self) {
        self.clear();
    }
}

fn ensure_client(node: &Embedded, app_name: &str, client: &mut Client) {
    if client.is_closed()
        && let Ok(fresh) = node.connect(app_name)
    {
        *client = fresh;
        eprintln!("app-core: reconnected {app_name} IPC client");
    }
}

fn run_push_loop(node: Embedded, mut client: Client, rx: Receiver<PushCmd>, shared: Arc<Shared>) {
    let mut state = PushWorkerState::default();
    loop {
        if shared.push_stopping.load(Ordering::Acquire) {
            return;
        }
        let cmd = match state.next_retry_at {
            None => match rx.recv() {
                Ok(cmd) => Some(cmd),
                Err(_) => return,
            },
            Some(deadline) => {
                match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok(cmd) => Some(cmd),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        };
        if shared.push_stopping.load(Ordering::Acquire) {
            return;
        }
        if matches!(cmd, Some(PushCmd::Stop)) {
            shared.push_synced.store(false, Ordering::Release);
            return;
        }
        ensure_client(&node, "push", &mut client);
        let now = Instant::now();
        match cmd {
            Some(PushCmd::Set {
                url,
                token,
                tags,
                reply,
            }) => {
                let res = state.on_set(&mut client, url, token, tags, now);
                shared
                    .push_synced
                    .store(state.is_registered_and_synced(), Ordering::Release);
                let _ = reply.send(res);
            }
            Some(PushCmd::TagsChanged(tags)) => {
                state.on_tags_changed(&mut client, tags, now);
                shared
                    .push_synced
                    .store(state.is_registered_and_synced(), Ordering::Release);
            }
            Some(PushCmd::StatusChanged { tags }) => {
                state.on_status_changed(&mut client, tags, now);
                shared
                    .push_synced
                    .store(state.is_registered_and_synced(), Ordering::Release);
            }
            Some(PushCmd::Clear { reply }) => {
                state.on_clear(&mut client);
                shared.push_synced.store(false, Ordering::Release);
                let _ = reply.send(());
            }
            Some(PushCmd::Stop) => unreachable!("handled above"),
            None => {
                state.on_retry_due(&mut client, now);
                shared
                    .push_synced
                    .store(state.is_registered_and_synced(), Ordering::Release);
            }
        }
    }
}

#[derive(Default)]
struct Shared {
    sync_error: Mutex<Option<String>>,
    /// The one change listener ([`on_change`]).
    listener: Mutex<Option<Listener>>,
    /// Whether an in-memory push registration is active (serialized with
    /// `App::push_cmds` on writes; checked lock-free by `run_loop`).
    push_active: AtomicBool,
    /// Whether the active push registration and current open conversation tags
    /// have been acknowledged by the issuer over `msg-push/1`.
    push_synced: AtomicBool,
    /// Set by `stop()` inside `App::push_cmds` so `run_push_loop` exits
    /// immediately without dispatching queued `Register` commands.
    push_stopping: AtomicBool,
}

impl Shared {
    /// Invoke the registered change listener, returning whether one was
    /// installed.
    fn notify(&self) -> bool {
        if let Some(f) = &*self.listener.lock().expect("listener") {
            f();
            true
        } else {
            false
        }
    }

    /// Record the inbox pass's outcome; whether it changed.
    fn set_sync_error(&self, e: Option<String>) -> bool {
        let mut g = self.sync_error.lock().expect("sync error");
        let changed = *g != e;
        *g = e;
        changed
    }
}

static APP: Mutex<Option<Arc<App>>> = Mutex::new(None);
static STARTING: Mutex<()> = Mutex::new(());

/// Derive the one-token `node.conf` name from a user display name: lowercased
/// ASCII, runs of non-alphanumeric characters collapsed into `-`, trimmed, and
/// cut to 32 bytes (falling back to `"device"` when empty).
pub fn node_name_from_display(display: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for ch in display.chars() {
        if ch.is_ascii_alphanumeric() {
            if dash && !out.is_empty() {
                out.push('-');
            }
            dash = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    out.truncate(32);
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "device".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Start this process's node and chat on `data_dir`, creating a phone
/// node there on first use (named `name`; ignored afterwards). Calling it
/// again with the same directory returns the running node; another
/// directory is refused while a node is running (call [`stop`] first to
/// switch directories in the same process).
///
/// Refuses directories protected by a local vault (`vault.meta` or
/// `.vault_migrating`); use the vault unlock/start APIs for encrypted
/// directories.
pub fn start(data_dir: &str, name: &str) -> Result<Me> {
    let _g = STARTING.lock().expect("start lock");
    let data = PathBuf::from(data_dir);
    ensure!(
        std::fs::symlink_metadata(data.join(node::vault::VAULT_MIGRATING_FILE)).is_err(),
        "directory {} has an interrupted vault migration; open it via the vault APIs",
        data.display()
    );
    ensure!(
        std::fs::symlink_metadata(data.join(node::vault::VAULT_META_FILE)).is_err(),
        "directory {} is vault-encrypted; unlock it via the vault APIs",
        data.display()
    );
    start_locked(data, name, None)
}

fn start_locked(data: PathBuf, name: &str, active_vault: Option<vault::ActiveVault>) -> Result<Me> {
    node::vault::harden_process();
    ensure!(
        std::fs::symlink_metadata(data.join(node::vault::VAULT_MIGRATING_FILE)).is_err(),
        "directory {} has an unrecovered .vault_migrating marker",
        data.display()
    );
    if let Some(app) = APP.lock().expect("app lock").clone() {
        ensure!(
            app.data == data,
            "a node already runs in this process, on {}",
            app.data.display()
        );
        return Ok(app.current_me());
    }
    let paths = Paths { data: data.clone() };
    let conf = data.join("node.conf");
    let fresh_display = if !conf.exists() {
        let display = node::chat::clean_name(name)?;
        if let Some(v) = &active_vault {
            init_encrypted(&paths, &node_name_from_display(&display), &v.meta, &v.keys)?;
        } else {
            init(&paths, &node_name_from_display(&display))?;
        }
        Some(display)
    } else {
        None
    };
    #[cfg(any(target_os = "android", target_os = "ios"))]
    log_to_file(&data)?;
    let cfg = load_conf(&conf)?;
    let (mut chat, node, cache, media_server) = if let Some(v) = &active_vault {
        let key_chat = NodeKey::load_encrypted(&paths.key(), &v.keys.identity, &v.keys.vault_id)?;
        let key_node = NodeKey::load_encrypted(&paths.key(), &v.keys.identity, &v.keys.vault_id)?;
        let chat = Chat::open_encrypted(&data, key_chat, &v.keys.chat_db)?;
        let node = daemon::spawn_with_vault(
            cfg.clone(),
            paths,
            daemon::VaultCreds {
                key: key_node,
                node_db_key: v.keys.node_db.clone(),
            },
        )?;
        let cache = match media::MediaCache::open_encrypted(
            &data,
            media::DEFAULT_CACHE_MAX_BYTES,
            v.keys.media.clone(),
        ) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                drop(chat);
                let _ = node.shutdown();
                return Err(e);
            }
        };
        let media_server = match media_server::MediaStreamServer::start(Arc::clone(&cache)) {
            Ok(s) => s,
            Err(e) => {
                drop(chat);
                let _ = node.shutdown();
                return Err(e);
            }
        };
        (chat, node, cache, Some(media_server))
    } else {
        let key = NodeKey::load_or_create(&paths.key())?;
        let chat = Chat::open(&data, key)?;
        let node = daemon::spawn(cfg.clone(), paths)?;
        let cache = match media::MediaCache::open(&data, media::DEFAULT_CACHE_MAX_BYTES) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                drop(chat);
                let _ = node.shutdown();
                return Err(e);
            }
        };
        (chat, node, cache, None)
    };
    let display_res = if let Some(d) = fresh_display {
        chat.seed_name(&d)
    } else {
        let fallback = if name.trim().is_empty() {
            cfg.name.as_str()
        } else {
            name
        };
        chat.seed_name(fallback)
    };
    let display = match display_res {
        Ok(d) => d,
        Err(e) => {
            if let Some(s) = &media_server {
                s.shutdown();
            }
            drop(chat);
            let _ = node.shutdown();
            return Err(e);
        }
    };
    let me = Me {
        id: HEXLOWER.encode(&chat.node_id().0),
        name: display.clone(),
    };
    let client = match node.connect(CHAT) {
        Ok(c) => c,
        Err(e) => {
            if let Some(s) = &media_server {
                s.shutdown();
            }
            drop(chat);
            let _ = node.shutdown();
            return Err(e);
        }
    };
    let push_client = match node.connect("push") {
        Ok(c) => c,
        Err(e) => {
            if let Some(s) = &media_server {
                s.shutdown();
            }
            drop(client);
            drop(chat);
            let _ = node.shutdown();
            return Err(e);
        }
    };
    let shared = Arc::new(Shared::default());
    let (push_tx, push_rx) = mpsc::channel();
    let push_shared = shared.clone();
    let push_node = node.clone();
    let push_thread = match std::thread::Builder::new()
        .name("push-sync".into())
        .spawn(move || run_push_loop(push_node, push_client, push_rx, push_shared))
    {
        Ok(h) => h,
        Err(e) => {
            if let Some(s) = &media_server {
                s.shutdown();
            }
            drop(client);
            drop(chat);
            let _ = node.shutdown();
            return Err(e.into());
        }
    };
    let (tx, rx) = mpsc::channel();
    let s = shared.clone();
    let status_seq = node.status_seq();
    let push_tx_chat = push_tx.clone();
    let chat_node = node.clone();
    let chat_thread = match std::thread::Builder::new()
        .name("chat".into())
        .spawn(move || run_loop(chat_node, chat, client, rx, s, status_seq, push_tx_chat))
    {
        Ok(h) => h,
        Err(e) => {
            shared.push_stopping.store(true, Ordering::Release);
            let _ = push_tx.send(PushCmd::Stop);
            drop(push_tx);
            let _ = push_thread.join();
            if let Some(s) = &media_server {
                s.shutdown();
            }
            let _ = node.shutdown();
            return Err(e.into());
        }
    };
    profiles::cache_profile_node_id(&data, &me.id);
    let vault_encrypted = active_vault.is_some();
    let app = Arc::new(App {
        data,
        me: me.clone(),
        display_name: Mutex::new(display),
        cmds: Mutex::new(Some(tx)),
        chat_thread: Mutex::new(Some(chat_thread)),
        push_cmds: Mutex::new(Some(push_tx)),
        push_thread: Mutex::new(Some(push_thread)),
        shared,
        node,
        attached: Mutex::new(BTreeMap::new()),
        conf: Mutex::new(()),
        cache,
        media_server,
        vault_encrypted,
        vault: Mutex::new(active_vault),
        transfers: media::TransferTracker::default(),
    });
    *APP.lock().expect("app lock") = Some(app);
    Ok(me)
}

/// Gracefully stop the running node and chat thread in this process (Cold Lock:
/// spec/vault.md §6), detaching any attached radio streams, aborting active
/// loopback media streams, closing `chat.db` / `chat.lock` / `node.db`,
/// locking and zeroizing the encrypted media cache key, sweeping ephemeral
/// decrypted temp files, zeroizing `MasterKey` and derived subkeys, and
/// resetting the node clock so [`start`] can later open the same or a
/// different data directory. Idempotent (a no-op if not started).
pub fn stop() -> Result<()> {
    let _g = STARTING.lock().expect("start lock");
    let Some(app) = APP.lock().expect("app lock").take() else {
        return Ok(());
    };
    *app.shared.listener.lock().expect("listener") = None;
    app.attached.lock().expect("radio").clear();
    if let Some(srv) = &app.media_server {
        srv.shutdown();
    }
    // Drop the chat command sender and serialize `push_active` / `push_stopping`
    // with `push_cmds` so no queued `Register` can run after Cold Lock begins
    // and `had_push` never misses an accepted `Set`.
    *app.cmds.lock().expect("cmds") = None;
    let had_push = {
        let mut g = app.push_cmds.lock().expect("push cmds");
        app.shared.push_stopping.store(true, Ordering::Release);
        app.shared.push_synced.store(false, Ordering::Release);
        let had = app.shared.push_active.swap(false, Ordering::AcqRel);
        if let Some(tx) = g.take() {
            let _ = tx.send(PushCmd::Stop);
        }
        had
    };
    if let Some(h) = app.chat_thread.lock().expect("chat thread").take() {
        let _ = h.join();
    }
    // Cold Lock: zeroize K_media, sweep ephemeral decrypted temp files, and
    // zeroize `MasterKey` + `VaultKeys` BEFORE any network unregister I/O so
    // vault secrets are never held in RAM while waiting on the network.
    app.cache.lock_and_zeroize();
    media::sweep_ephemeral_files(&app.data);
    *app.vault.lock().expect("vault") = None;
    // Best-effort `Unregister` with a hard 1.5 s cap while the node is still
    // running (and vault secrets are already zeroized).
    if had_push && let Ok(mut client) = app.node.connect("push-stop") {
        let _ = client.set_read_timeout(Some(PUSH_STOP_TIMEOUT));
        if issuer_is_up(&mut client).unwrap_or(false) {
            let _ = client.push_unregister(None);
        }
    }
    let shutdown_res = app.node.shutdown();
    if let Some(h) = app.push_thread.lock().expect("push thread").take() {
        let _ = h.join();
    }
    shutdown_res?;
    Ok(())
}

/// Whether a node is currently running in this process.
pub fn is_started() -> bool {
    APP.lock().expect("app lock").is_some()
}

/// Cancel an unused restore slot. Serialize with any in-process import or
/// startup so a published profile remains registered, including after an error.
pub fn discard_unused_profile(root_dir: &str, id: &str) -> Result<()> {
    let _g = STARTING.lock().expect("start lock");
    profiles::discard_unused_profile(root_dir, id)
}

/// Remove a saved profile and delete its local data directory. Refuses if the
/// profile's node is currently running in this process (call [`stop`] first).
pub fn delete_profile(root_dir: &str, id: &str) -> Result<Option<Profile>> {
    let _g = STARTING.lock().expect("start lock");
    let running = APP
        .lock()
        .expect("app lock")
        .as_ref()
        .map(|a| a.data.clone());
    profiles::delete_profile(root_dir, id, running.as_ref())
}

/// A phone node's configuration: one QUIC interface that only dials out
/// (an ephemeral port; nothing needs to reach it), no radio until one is
/// added ([`interface_add`]), no enrollment listener, and the chat as the
/// unicast receiver.
fn init(paths: &Paths, name: &str) -> Result<()> {
    daemon::create_data_dir(&paths.data)?;
    NodeKey::load_or_create(&paths.key())?;
    let text = format!(
        "version {}\nname {name}\ninterface quic0 quic [::]:0\nunicast_receiver {CHAT}\n",
        node::config::CONFIG_VERSION
    );
    NodeConfig::parse(&text).context("the node's name")?;
    std::fs::write(paths.data.join("node.conf"), text)?;
    Ok(())
}

fn init_encrypted(
    paths: &Paths,
    name: &str,
    meta: &node::vault::VaultMeta,
    keys: &node::vault::VaultKeys,
) -> Result<()> {
    // Validate node.conf syntax BEFORE touching disk so invalid input never
    // leaves a partial encrypted directory or committed `vault.meta`.
    let text = format!(
        "version {}\nname {name}\ninterface quic0 quic [::]:0\nunicast_receiver {CHAT}\n",
        node::config::CONFIG_VERSION
    );
    NodeConfig::parse(&text).context("the node's name")?;
    daemon::create_data_dir(&paths.data)?;
    node::vault::init_encrypted_dir(&paths.data, &text, meta, keys)
}

/// Send the node's log (stderr) to `node.log` in the data directory: a
/// phone shows a process's stderr nowhere.
#[cfg(any(target_os = "android", target_os = "ios"))]
fn log_to_file(data: &Path) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    let log = data.join("node.log");
    if std::fs::metadata(&log).is_ok_and(|m| m.len() > LOG_MAX) {
        std::fs::rename(&log, data.join("node.log.1"))?;
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)?;
    // SAFETY: dup2 on two valid descriptors; stderr now refers to the file.
    ensure!(
        unsafe { libc::dup2(f.as_raw_fd(), libc::STDERR_FILENO) } >= 0,
        "redirecting stderr: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

/// Result of creating an encrypted `.tycus` identity backup (spec/backup.md).
#[derive(Clone, PartialEq, Eq)]
pub struct BackupResult {
    pub path: String,
    pub recovery_code: String,
    pub bytes: u64,
    pub has_network: bool,
    pub media_count: u32,
    pub admin_groups: u32,
}

impl std::fmt::Debug for BackupResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupResult")
            .field("path", &self.path)
            .field("recovery_code", &"[REDACTED]")
            .field("bytes", &self.bytes)
            .field("has_network", &self.has_network)
            .field("media_count", &self.media_count)
            .field("admin_groups", &self.admin_groups)
            .finish()
    }
}

impl Drop for BackupResult {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.recovery_code.zeroize();
    }
}

/// Result of restoring an encrypted `.tycus` identity backup (spec/backup.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreResult {
    pub id: String,
    pub has_network: bool,
    pub media_count: u32,
    pub member_rejoins: u32,
    pub admin_archived: u32,
}

/// Export this device's identity, network enrollment, radio media, and
/// sanitized chat history into an encrypted `.tycus` backup file at `out_path`
/// protected by a fresh 30-digit recovery code (spec/backup.md).
pub fn export_backup(out_path: &str) -> Result<BackupResult> {
    let app = app()?;
    let data = app.data.clone();
    let out = PathBuf::from(out_path);
    let out_str = out_path.to_owned();
    let mut code = zeroize::Zeroizing::new(node::backup::generate_recovery_code());
    let key = {
        let key_path = Paths { data: data.clone() }.key();
        if app.vault_encrypted {
            let vg = app.vault.lock().expect("vault");
            let v = vg
                .as_ref()
                .ok_or_else(|| kinded(ErrorKind::NotStarted, "the node isn't started"))?;
            NodeKey::load_encrypted(&key_path, &v.keys.identity, &v.keys.vault_id)?
        } else {
            ensure!(
                key_path.exists(),
                "node key {} is missing",
                key_path.display()
            );
            NodeKey::load_or_create(&key_path)?
        }
    };
    run_on_chat(
        app.as_ref(),
        move |chat, client| {
            let me = chat.node_id();
            ensure!(
                me.0 == key.node_id(),
                "active session identity mismatch during backup export"
            );
            let admin_groups = chat
                .status()?
                .iter()
                .filter(|c| c.admin == me && !c.closed)
                .count() as u32;
            let summary = node::backup::export_live(
                &data,
                &key,
                client,
                Some(chat),
                &out,
                code.as_str(),
                node::backup::KdfParams::default(),
            )?;
            Ok(BackupResult {
                path: out_str,
                recovery_code: std::mem::take(&mut *code),
                bytes: summary.bytes as u64,
                has_network: summary.has_network,
                media_count: summary.media_count as u32,
                admin_groups,
            })
        },
        |_| false,
    )
}

/// Restore an encrypted `.tycus` backup file at a fresh `data_dir` path
/// before calling [`start`] (spec/backup.md §5).
///
/// Publishes the complete directory after validation. The destination must
/// be absent and the embedded node must be stopped.
pub fn import_backup(data_dir: &str, backup_path: &str, passphrase: &str) -> Result<RestoreResult> {
    let _g = STARTING.lock().expect("start lock");
    ensure!(
        APP.lock().expect("app lock").is_none(),
        "cannot restore a backup while a node is already running"
    );
    let summary = node::backup::import_dir(
        Path::new(data_dir),
        Path::new(backup_path),
        passphrase,
        node::backup::ImportOptions::default(),
    )?;
    Ok(RestoreResult {
        id: hex_id(summary.node_id),
        has_network: summary.has_network,
        media_count: summary.media_count as u32,
        member_rejoins: summary.member_rejoins as u32,
        admin_archived: summary.admin_archived as u32,
    })
}

/// Restore a `.tycus` backup directly into a fresh encrypted `Device`-slot
/// vault without writing plaintext SQLite to disk (spec/vault.md §6).
pub fn import_backup_encrypted(
    data_dir: &str,
    backup_path: &str,
    passphrase: &str,
    vault_id_hex: &str,
    key_alias: &str,
    os_blob: Vec<u8>,
    kek: &[u8],
) -> Result<RestoreResult> {
    let _g = STARTING.lock().expect("start lock");
    ensure!(
        APP.lock().expect("app lock").is_none(),
        "cannot restore a backup while a node is already running"
    );
    let dir = Path::new(data_dir);
    let kek_arr = vault::parse_key32(kek, "kek")?;
    let (meta, _mk, keys) =
        vault::build_new_device_vault(vault_id_hex, key_alias, os_blob, &kek_arr)?;
    let summary = node::backup::import_dir_encrypted(
        dir,
        Path::new(backup_path),
        passphrase,
        node::backup::ImportOptions::default(),
        &meta,
        &keys,
    )?;
    let id = hex_id(summary.node_id);
    profiles::cache_profile_node_id(dir, &id);
    Ok(RestoreResult {
        id,
        has_network: summary.has_network,
        media_count: summary.media_count as u32,
        member_rejoins: summary.member_rejoins as u32,
        admin_archived: summary.admin_archived as u32,
    })
}

// ---- Local Vault & App Lock API (spec/vault.md) -----------------------------

/// Read-only inspection of `data_dir` (spec/vault.md §6).
pub fn vault_inspect(data_dir: &str) -> Result<VaultInspect> {
    vault::inspect(data_dir)
}

/// Sweep `media_cache/tmp` ephemeral decrypted files while locked (before
/// showing the passcode screen), and any `vault.meta` temporary file left by
/// an interrupted write (spec/vault.md §4.3). Refuses if any node is currently
/// running so an active share export is never swept underneath a share sheet.
/// The media sweep is best-effort; failing to list the data directory or to
/// remove a `vault.meta` temporary file is an error.
pub fn vault_sweep_locked(data_dir: &str) -> Result<()> {
    let _g = STARTING.lock().expect("start lock");
    ensure!(
        APP.lock().expect("app lock").is_none(),
        "cannot run locked media sweep while a node is running"
    );
    ensure!(
        !std::fs::symlink_metadata(data_dir)
            .context("looking up the data directory")?
            .file_type()
            .is_symlink(),
        "the data directory is a symlink"
    );
    media::sweep_ephemeral_files(Path::new(data_dir));
    for entry in std::fs::read_dir(data_dir).context("listing the data directory")? {
        let entry = entry.context("listing the data directory")?;
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|n| n.starts_with(node::vault::VAULT_META_TMP_PREFIX))
            || !entry.file_type()?.is_file()
        {
            continue;
        }
        match std::fs::remove_file(entry.path()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("removing a leftover vault.meta temporary file"),
        }
    }
    // Every time, not only after a removal: a retry after a failed sync finds
    // nothing left to remove and must still make the earlier removal durable.
    #[cfg(unix)]
    std::fs::File::open(data_dir)
        .and_then(|dir| dir.sync_all())
        .context("syncing the data directory")?;
    Ok(())
}

/// Desktop file key store: create a fresh 32-byte key at `<root>/.keys/<alias>`
/// (create-only). Compiled as an error stub on Android and iOS.
pub fn vault_file_key_create(root_dir: &str, key_alias: &str) -> Result<Vec<u8>> {
    let kek = node::vault::file_key_store::create(Path::new(root_dir), key_alias)?;
    Ok(kek.to_vec())
}

/// Desktop file key store: read the 32-byte key at `<root>/.keys/<alias>`.
/// Compiled as an error stub on Android and iOS.
pub fn vault_file_key_open(root_dir: &str, key_alias: &str) -> Result<Vec<u8>> {
    let kek = node::vault::file_key_store::open(Path::new(root_dir), key_alias)?;
    Ok(kek.to_vec())
}

/// Desktop file key store: delete `<root>/.keys/<alias>` if present.
/// Compiled as an error stub on Android and iOS.
pub fn vault_file_key_delete(root_dir: &str, key_alias: &str) -> Result<()> {
    node::vault::file_key_store::delete(Path::new(root_dir), key_alias)
}

/// Initialize a fresh encrypted directory using an OS/file 32-byte wrapping
/// key, then start the embedded node and return both identity and active vault
/// policy. Refuses pre-`v0.1.0-rc6` unencrypted directories.
pub fn vault_init_or_migrate_device(
    data_dir: &str,
    name: &str,
    vault_id_hex: &str,
    key_alias: &str,
    os_blob: Vec<u8>,
    kek: &[u8],
) -> Result<VaultUnlocked> {
    let _g = STARTING.lock().expect("start lock");
    ensure!(
        APP.lock().expect("app lock").is_none(),
        "a node already runs in this process; stop it before initializing a vault"
    );
    let dir = PathBuf::from(data_dir);
    let _ = node::vault::recover_pending_migration(&dir)?;
    ensure!(
        matches!(
            std::fs::symlink_metadata(dir.join(node::vault::VAULT_META_FILE)),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        ),
        "directory {} already has vault.meta",
        dir.display()
    );
    for existing in [
        "node.conf",
        "node.key",
        "node.db",
        "node.db-wal",
        "node.db-shm",
        "node.db-journal",
        "chat.db",
        "chat.db-wal",
        "chat.db-shm",
        "chat.db-journal",
    ] {
        ensure!(
            matches!(
                std::fs::symlink_metadata(dir.join(existing)),
                Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
            ),
            "unencrypted pre-rc6 profile artifact {existing} in {} is no longer supported for in-place migration",
            dir.display()
        );
    }
    node::chat::clean_name(name)?;
    let kek_arr = vault::parse_key32(kek, "kek")?;
    let (meta, mk, keys) =
        vault::build_new_device_vault(vault_id_hex, key_alias, os_blob, &kek_arr)?;
    let active = vault::ActiveVault {
        meta,
        master_key: mk,
        keys,
    };
    let info = vault::active_info(Some(&active));
    let me = start_locked(dir, name, Some(active))?;
    Ok(VaultUnlocked { me, info })
}

/// Unlock an existing encrypted vault using a 32-byte OS/file wrapping key
/// (`is_biometric = false` for `Device` slot, `true` for `Biometric` slot),
/// returning both identity and active vault policy.
pub fn vault_unlock_with_os_key(
    data_dir: &str,
    name: &str,
    is_biometric: bool,
    kek: &[u8],
) -> Result<VaultUnlocked> {
    let _g = STARTING.lock().expect("start lock");
    ensure!(
        APP.lock().expect("app lock").is_none(),
        "stop the running node before unlocking a vault"
    );
    let dir = PathBuf::from(data_dir);
    let _ = node::vault::recover_pending_migration(&dir)?;
    let meta = node::vault::VaultMeta::load(&dir)?;
    let kek_arr = vault::parse_key32(kek, "kek")?;
    let slot_type = if is_biometric {
        node::vault::SLOT_BIOMETRIC
    } else {
        node::vault::SLOT_DEVICE
    };
    let (mk, keys) = meta.unwrap_os_slot(slot_type, &kek_arr)?;
    if is_biometric {
        let _ = node::vault::VaultBackoff::reset(&dir);
        vault::clear_monotonic_lockout(&dir);
    }
    let active = vault::ActiveVault {
        meta,
        master_key: mk,
        keys,
    };
    let info = vault::active_info(Some(&active));
    let me = start_locked(dir, name, Some(active))?;
    Ok(VaultUnlocked { me, info })
}

/// Attempt passcode unlock with persisted + monotonic brute-force throttling
/// and optional opt-in wipe (spec/vault.md §5).
pub fn vault_unlock_with_passcode(
    root_dir: &str,
    data_dir: &str,
    name: &str,
    passcode: &str,
) -> Result<VaultPasscodeUnlockResult> {
    let _g = STARTING.lock().expect("start lock");
    ensure!(
        APP.lock().expect("app lock").is_none(),
        "stop the running node before unlocking a vault"
    );
    let dir = PathBuf::from(data_dir);
    let _ = node::vault::recover_pending_migration(&dir)?;
    ensure!(
        !passcode.is_empty() && passcode.len() <= node::vault::MAX_PASSCODE_LEN,
        "passcode must be 1..={} bytes",
        node::vault::MAX_PASSCODE_LEN
    );
    let meta = node::vault::VaultMeta::load(&dir)?;
    ensure!(
        meta.has_passcode_slot(),
        "vault does not have a Passcode slot"
    );
    let backoff = node::vault::VaultBackoff::load(&dir);
    let remaining = vault::effective_lockout_remaining_s(&dir, &backoff);
    if remaining > 0 {
        return Ok(VaultPasscodeUnlockResult {
            outcome: PasscodeUnlockOutcome::LockedOut,
            me: None,
            info: None,
            consecutive_failures: backoff.consecutive_failures,
            lockout_remaining_s: remaining,
            attempts_until_wipe: meta
                .lock_policy
                .wipe_after_failures
                .map(|limit| u32::from(limit).saturating_sub(backoff.consecutive_failures)),
            delete_os_key_aliases: Vec::new(),
        });
    }
    match meta.unwrap_passcode(passcode) {
        Ok((mk, keys)) => {
            let _ = node::vault::VaultBackoff::reset(&dir);
            vault::clear_monotonic_lockout(&dir);
            let active = vault::ActiveVault {
                meta,
                master_key: mk,
                keys,
            };
            let info = vault::active_info(Some(&active));
            let me = start_locked(dir, name, Some(active))?;
            Ok(VaultPasscodeUnlockResult {
                outcome: PasscodeUnlockOutcome::Unlocked,
                me: Some(me),
                info: Some(info),
                consecutive_failures: 0,
                lockout_remaining_s: 0,
                attempts_until_wipe: None,
                delete_os_key_aliases: Vec::new(),
            })
        }
        Err(e) if e.is::<node::vault::WrongPasscode>() => {
            vault::handle_passcode_failure(Path::new(root_dir), &dir, &meta)
        }
        Err(e) => Err(e),
    }
}

/// Active vault summary for the currently running node.
pub fn vault_active_info() -> Result<VaultActiveInfo> {
    let app = app()?;
    let vg = app.vault.lock().expect("vault");
    // An uncertain commit clears the vault before `stop()` finishes; that
    // session is not one without a passcode.
    ensure!(!app.vault_encrypted || vg.is_some(), "vault is locking");
    Ok(vault::active_info(vg.as_ref()))
}

/// Verify the user's current passcode while unlocked with persisted + monotonic
/// brute-force throttling (for re-authentication before backup export or
/// security settings changes, spec/vault.md §5–§6).
pub fn vault_verify_current_passcode(passcode: &str) -> Result<bool> {
    let app = app()?;
    let vg = app.vault.lock().expect("vault");
    let active = vg
        .as_ref()
        .ok_or_else(|| anyhow!("vault is not active on this session"))?;
    vault::verify_active_passcode_throttled(&app.data, active, passcode)
}

/// End the session when a vault mutation could not confirm its `vault.meta`
/// write (spec/vault.md §3, "Uncertain commit"): the file on disk may be the
/// old or the new one, so the node stops before the error is returned and the
/// caller starts again from what is on disk. The active vault is dropped
/// before `vault` is released, so a caller queued on the lock finds no active
/// vault instead of changing metadata that may not match disk.
fn stop_if_commit_uncertain<T>(
    mut vault: std::sync::MutexGuard<'_, Option<vault::ActiveVault>>,
    res: Result<T>,
) -> Result<T> {
    if let Err(e) = &res
        && error_kind(e) == ErrorKind::CommitUncertain
    {
        *vault = None;
        drop(vault);
        let _ = stop();
    }
    res
}

/// Enable App Lock (`Device` → `Passcode` slot). Returns the old OS/file
/// `Device` key alias to delete *after* commit (filtered against sibling profiles).
pub fn vault_enable_passcode(
    passcode: &str,
    kind: VaultPasscodeKind,
    timeout_s: u32,
    hide_in_switcher: bool,
    wipe_after_failures: Option<u8>,
) -> Result<VaultSlotChangeResult> {
    let app = app()?;
    let mut vg = app.vault.lock().expect("vault");
    let active = vg
        .as_mut()
        .ok_or_else(|| anyhow!("vault is not active on this session"))?;
    let res = vault::enable_passcode_on_active(
        &app.data,
        active,
        passcode,
        kind,
        timeout_s,
        hide_in_switcher,
        wipe_after_failures,
    );
    let res = stop_if_commit_uncertain(vg, res)?;
    app.shared.notify();
    Ok(res)
}

/// Change the active vault's passcode (`Passcode` → new `Passcode` slot,
/// preserving any existing `Biometric` slot).
pub fn vault_change_passcode(
    current_passcode: &str,
    new_passcode: &str,
    new_kind: VaultPasscodeKind,
) -> Result<VaultActiveInfo> {
    let app = app()?;
    let mut vg = app.vault.lock().expect("vault");
    let active = vg
        .as_mut()
        .ok_or_else(|| anyhow!("vault is not active on this session"))?;
    let info = vault::change_passcode_on_active(
        &app.data,
        active,
        current_passcode,
        new_passcode,
        new_kind,
    );
    let info = stop_if_commit_uncertain(vg, info)?;
    app.shared.notify();
    Ok(info)
}

/// Disable App Lock (`Passcode` → `Device` slot) using a fresh OS/file 32-byte
/// wrapping key. Requires current passcode re-authentication before modifying
/// slots. Returns any removed OS `Biometric` key alias (filtered against sibling
/// profiles) to delete after commit.
pub fn vault_commit_disable_passcode(
    current_passcode: &str,
    key_alias: &str,
    os_blob: Vec<u8>,
    kek: &[u8],
) -> Result<VaultSlotChangeResult> {
    let app = app()?;
    let mut vg = app.vault.lock().expect("vault");
    let active = vg
        .as_mut()
        .ok_or_else(|| anyhow!("vault is not active on this session"))?;
    let verified = vault::verify_active_passcode_required(&app.data, active, current_passcode)?;
    let kek_arr = vault::parse_key32(kek, "kek")?;
    let res = vault::commit_disable_passcode_on_active(
        &app.data, active, verified, key_alias, os_blob, &kek_arr,
    );
    let res = stop_if_commit_uncertain(vg, res)?;
    app.shared.notify();
    Ok(res)
}

/// Commit a new OS `Biometric` slot to the active vault's `vault.meta` using a
/// fresh 32-byte OS wrapping key. Returns any replaced old `Biometric` alias
/// (filtered against sibling profiles) to delete after commit.
pub fn vault_commit_biometric_slot(
    key_alias: &str,
    os_blob: Vec<u8>,
    kek: &[u8],
) -> Result<VaultSlotChangeResult> {
    let app = app()?;
    let mut vg = app.vault.lock().expect("vault");
    let active = vg
        .as_mut()
        .ok_or_else(|| anyhow!("vault is not active on this session"))?;
    let kek_arr = vault::parse_key32(kek, "kek")?;
    let res = vault::commit_biometric_on_active(&app.data, active, key_alias, os_blob, &kek_arr);
    let res = stop_if_commit_uncertain(vg, res)?;
    app.shared.notify();
    Ok(res)
}

/// Remove the `Biometric` slot from the active vault. Returns the removed OS
/// biometric key alias (filtered against sibling profiles) to delete *after* commit.
pub fn vault_disable_biometric() -> Result<VaultSlotChangeResult> {
    let app = app()?;
    let mut vg = app.vault.lock().expect("vault");
    let active = vg
        .as_mut()
        .ok_or_else(|| anyhow!("vault is not active on this session"))?;
    let res = vault::disable_biometric_on_active(&app.data, active);
    let res = stop_if_commit_uncertain(vg, res)?;
    app.shared.notify();
    Ok(res)
}

/// Update `timeout_s`, `hide_in_switcher`, and `wipe_after_failures` on the
/// active vault.
pub fn vault_update_policy(
    timeout_s: u32,
    hide_in_switcher: bool,
    wipe_after_failures: Option<u8>,
) -> Result<VaultActiveInfo> {
    let app = app()?;
    let mut vg = app.vault.lock().expect("vault");
    let active = vg
        .as_mut()
        .ok_or_else(|| anyhow!("vault is not active on this session"))?;
    let info = vault::update_policy_on_active(
        &app.data,
        active,
        timeout_s,
        hide_in_switcher,
        wipe_after_failures,
    );
    let info = stop_if_commit_uncertain(vg, info)?;
    app.shared.notify();
    Ok(info)
}

/// Return the unshared OS/file key aliases named in `data_dir/vault.meta`
/// (skipping any alias also named in another profile's `vault.meta`).
pub fn vault_profile_os_aliases(root_dir: &str, data_dir: &str) -> Vec<String> {
    vault::profile_os_aliases(Path::new(root_dir), Path::new(data_dir))
}

/// Crypto-shred and wipe `data_dir` (refused while running on `data_dir`).
/// Returns the unshared OS/file key aliases to delete.
pub fn vault_wipe_dir(root_dir: &str, data_dir: &str) -> Result<Vec<String>> {
    let _g = STARTING.lock().expect("start lock");
    let dir = Path::new(data_dir);
    if let Ok(m) = std::fs::symlink_metadata(dir) {
        ensure!(
            !m.file_type().is_symlink(),
            "refusing to wipe symlinked data directory {}",
            dir.display()
        );
    }
    if let Some(running) = APP.lock().expect("app lock").as_ref() {
        let same = match (
            std::fs::canonicalize(&running.data),
            std::fs::canonicalize(dir),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => running.data == dir,
        };
        ensure!(!same, "stop the running node before wiping its vault");
    }
    let aliases = vault::profile_os_aliases(Path::new(root_dir), dir);
    vault::wipe_data_dir(dir)?;
    vault::clear_monotonic_lockout(dir);
    Ok(aliases)
}

/// Signal that the device network changed or the app resumed from background:
/// rebinds ephemeral QUIC UDP sockets, wakes sleeping dialers, clears
/// unreachable gateway backoff, and reopens the loopback media server's
/// listener.
pub fn network_changed() -> Result<()> {
    let app = app()?;
    if let Some(srv) = &app.media_server {
        srv.reopen_listener();
    }
    app.node.network_changed()?;
    app.shared.notify();
    Ok(())
}

/// Pause or resume QUIC links and dialers (mobile background lifecycle)
/// without affecting LoRa radios. Suspending sends immediate QUIC
/// `CONNECTION_CLOSE` frames so the home server observes the device as
/// offline right away instead of waiting for `IDLE_TIMEOUT`.
pub fn set_quic_suspended(suspended: bool) -> Result<()> {
    let app = app()?;
    if !suspended && let Some(srv) = &app.media_server {
        srv.reopen_listener();
    }
    app.node.set_quic_suspended(suspended)?;
    app.shared.notify();
    Ok(())
}

/// Whether the active push registration and current open conversation tags
/// have been acknowledged by this device's issuer over `msg-push/1`.
pub fn push_synced() -> bool {
    let Ok(app) = app() else {
        return false;
    };
    app.shared.push_synced.load(Ordering::Acquire)
}

/// Register (or update) this device's wake-up push endpoint in memory and
/// sync it with the issuer along with all currently open conversation tags.
///
/// The registration is kept in memory only (cleared on [`stop`] / Cold Lock)
/// and is automatically re-synced off the chat thread whenever open
/// conversations change or the link to the issuer comes up.
pub fn set_push_registration(push_url: String, auth_token: String) -> Result<()> {
    node::push::validate_url(&push_url)?;
    node::push::validate_auth_token(&auth_token)?;
    let app = app()?;
    let tags = run_on_chat(&app, |chat, _| open_conv_tags(chat), |_| false)?;
    let (rtx, rrx) = mpsc::sync_channel(1);
    let send_res = {
        let g = app.push_cmds.lock().expect("push cmds");
        match g.as_ref() {
            Some(tx) => {
                app.shared.push_active.store(true, Ordering::Release);
                tx.send(PushCmd::Set {
                    url: push_url,
                    token: auth_token,
                    tags,
                    reply: rtx,
                })
                .map_err(|_| anyhow!("the push-sync thread stopped"))
            }
            None => Err(kinded(ErrorKind::NotStarted, "the node isn't started")),
        }
    };
    send_res?;
    rrx.recv()
        .map_err(|_| anyhow!("the push-sync thread stopped"))?
}

/// Clear the active in-memory push registration and best-effort send
/// `Unregister` to this device's issuer over `msg-push/1`.
pub fn clear_push_registration() -> Result<()> {
    let app = app()?;
    let (rtx, rrx) = mpsc::sync_channel(1);
    let send_res = {
        let g = app.push_cmds.lock().expect("push cmds");
        match g.as_ref() {
            Some(tx) => {
                app.shared.push_active.store(false, Ordering::Release);
                app.shared.push_synced.store(false, Ordering::Release);
                tx.send(PushCmd::Clear { reply: rtx })
                    .map_err(|_| anyhow!("the push-sync thread stopped"))
            }
            None => Err(kinded(ErrorKind::NotStarted, "the node isn't started")),
        }
    };
    send_res?;
    let _ = rrx.recv();
    Ok(())
}

fn open_conv_tags(chat: &Chat<NodeKey>) -> Result<Vec<GroupTag>> {
    let mut tags: Vec<GroupTag> = chat
        .status()?
        .into_iter()
        .filter(|c| !c.closed && c.superseded_by.is_none())
        .map(|c| c.tag)
        .collect();
    tags.sort();
    tags.dedup();
    tags.truncate(node::push::MAX_TAGS);
    Ok(tags)
}

fn issuer_is_up(client: &mut Client) -> Result<bool> {
    let Some(issuer) = client.status()?.issuer else {
        return Ok(false);
    };
    Ok(client.peers()?.iter().any(|p| p.node_id == issuer && p.up))
}

/// The last `lines` lines of the node's log file, if it writes one (on a
/// phone; elsewhere the log is the process's stderr).
pub fn log_tail(lines: usize) -> Result<Vec<String>> {
    let app = app()?;
    let text = match std::fs::read_to_string(app.data.join("node.log")) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let all: Vec<&str> = text.lines().collect();
    Ok(all[all.len().saturating_sub(lines)..]
        .iter()
        .map(|l| (*l).to_owned())
        .collect())
}

fn app() -> Result<Arc<App>> {
    APP.lock()
        .expect("app lock")
        .clone()
        .ok_or_else(|| kinded(ErrorKind::NotStarted, "the node isn't started"))
}

/// Run the action `f` on the chat thread, in order with every other call,
/// and wait for its result. A change is announced after it.
fn call<T: Send + 'static>(
    f: impl FnOnce(&mut Chat<NodeKey>, &mut Client) -> Result<T> + Send + 'static,
) -> Result<T> {
    run_on_chat(app()?.as_ref(), f, |_| true)
}

/// [`call`] for a read: no change is announced after it.
fn query<T: Send + 'static>(
    f: impl FnOnce(&mut Chat<NodeKey>, &mut Client) -> Result<T> + Send + 'static,
) -> Result<T> {
    run_on_chat(app()?.as_ref(), f, |_| false)
}

/// Run `f` on the chat thread; a change is announced after it when
/// `changes` says so of its result.
fn run_on_chat<T: Send + 'static>(
    app: &App,
    f: impl FnOnce(&mut Chat<NodeKey>, &mut Client) -> Result<T> + Send + 'static,
    changes: fn(&Result<T>) -> bool,
) -> Result<T> {
    let (tx, rx) = mpsc::sync_channel(1);
    let send_res = {
        let g = app.cmds.lock().expect("cmds");
        match g.as_ref() {
            Some(cmds) => cmds
                .send(Box::new(move |chat, client| {
                    let r = f(chat, client);
                    let changed = changes(&r);
                    let _ = tx.send(r);
                    changed
                }))
                .map_err(|_| anyhow!("the chat thread stopped")),
            None => Err(kinded(ErrorKind::NotStarted, "the node isn't started")),
        }
    };
    send_res?;
    rx.recv().map_err(|_| anyhow!("the chat thread stopped"))?
}

/// The chat thread: it waits for a UI call (at most [`TICK`]), runs the
/// queued calls, then an inbox pass, which also sends held actions and
/// due retries. Calls run at once; a delivery is seen within a tick. After
/// a failed pass (a delivery that can't be handled now, or the node gone)
/// passes back off, and calls still run.
fn run_loop(
    node: Embedded,
    mut chat: Chat<NodeKey>,
    mut client: Client,
    rx: Receiver<Cmd>,
    shared: Arc<Shared>,
    status_seq: Arc<AtomicUsize>,
    push_tx: Sender<PushCmd>,
) {
    let mut backoff = Duration::ZERO;
    let mut retry_at = Instant::now();
    let mut beat = Instant::now();
    let mut last_status_seq = 0usize;
    let mut last_push_status_seq = 0usize;
    let mut last_open_tags: Option<Vec<GroupTag>> = None;
    loop {
        let mut changed = false;
        let wait = if backoff.is_zero() {
            TICK
        } else {
            retry_at.saturating_duration_since(Instant::now()).min(TICK)
        };
        match rx.recv_timeout(wait) {
            Ok(cmd) => {
                ensure_client(&node, CHAT, &mut client);
                changed |= cmd(&mut chat, &mut client);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        loop {
            match rx.try_recv() {
                Ok(cmd) => {
                    ensure_client(&node, CHAT, &mut client);
                    changed |= cmd(&mut chat, &mut client);
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }
        let now = Instant::now();
        if now >= retry_at {
            ensure_client(&node, CHAT, &mut client);
            match chat.sync(&mut client) {
                Ok(st) => {
                    backoff = Duration::ZERO;
                    changed |= shared.set_sync_error(None);
                    changed |= st.processed + st.dropped + st.duplicates + st.pcs_actions > 0;
                }
                Err(e) => {
                    backoff = (backoff * 2).clamp(BACKOFF_MIN, BACKOFF_MAX);
                    retry_at = now + backoff;
                    changed |= shared.set_sync_error(Some(format!("{e:#}")));
                }
            }
        }
        let seq = status_seq.load(Ordering::Acquire);
        let status_changed = seq != last_push_status_seq;
        if status_changed {
            last_push_status_seq = seq;
        }
        if seq != last_status_seq {
            changed = true;
        }
        if shared.push_active.load(Ordering::Acquire) {
            if status_changed {
                if let Ok(tags) = open_conv_tags(&chat) {
                    last_open_tags = Some(tags.clone());
                    let _ = push_tx.send(PushCmd::StatusChanged { tags });
                }
            } else if changed
                && let Ok(tags) = open_conv_tags(&chat)
                && last_open_tags.as_ref() != Some(&tags)
            {
                last_open_tags = Some(tags.clone());
                let _ = push_tx.send(PushCmd::TagsChanged(tags));
            }
        } else {
            last_open_tags = None;
        }
        if beat.elapsed() >= HEARTBEAT {
            beat = Instant::now();
            changed = true;
        }
        if changed && shared.notify() {
            last_status_seq = seq;
        }
    }
}

/// Call `f` after anything the UI shows may have changed. It runs on the
/// chat thread, so it must not call any `app_core` function (that call
/// waits for the chat thread: a deadlock). Post to another thread, such
/// as a stream sink, and ask again from there. A second call replaces the
/// listener: an app relaunched in the same process (a new Dart isolate on
/// Android) subscribes again, and the old one is gone.
pub fn on_change(f: impl Fn() + Send + Sync + 'static) -> Result<()> {
    *app()?.shared.listener.lock().expect("listener") = Some(Box::new(f));
    Ok(())
}

pub fn me() -> Result<Me> {
    Ok(app()?.current_me())
}

/// Change this device's display name and broadcast a `Name` message to every
/// active conversation (spec/mls.md §4). Returns the trimmed name.
pub fn set_name(name: &str) -> Result<String> {
    let clean = node::chat::clean_name(name)?;
    let name = clean.clone();
    let saved = call(move |chat, client| chat.set_name(&name, client))?;
    *app()?.display_name.lock().expect("display_name") = saved.clone();
    // Notify again after updating `display_name` so listeners reading `me()`
    // see the new name immediately.
    app()?.shared.notify();
    Ok(saved)
}

/// Every member's received display name (spec/mls.md §4).
pub fn names() -> Result<Vec<MemberName>> {
    query(|chat, _| {
        Ok(chat
            .names()?
            .into_iter()
            .map(|(id, name)| MemberName {
                id: hex_id(id),
                name,
            })
            .collect())
    })
}

/// Non-secret summary of a `msg1:` network invitation token, for previewing
/// before re-enrolling an already-joined device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteInfo {
    /// Hex node ID of the issuer named in the token.
    pub issuer: String,
    /// Whether the token grants network-admin (`MAY_ADD`) authority.
    pub is_admin: bool,
    /// Whether the token also embeds a `chat2:` conversation offer.
    pub has_offer: bool,
}

/// Inspect a `msg1:` network invitation without enrolling or dialing.
pub fn inspect_invite(token: &str) -> Result<InviteInfo> {
    let t = decode_token(token.trim())?;
    Ok(InviteInfo {
        issuer: hex_id(NodeId(t.issuer_id())),
        is_admin: t.flags & mesh_core::cred::MAY_ADD != 0,
        has_offer: t.offer.is_some(),
    })
}

/// Enroll with the network the invitation `token` is for, and when it
/// carries a conversation offer, ask to join that conversation.
pub fn join(token: &str) -> Result<()> {
    let token = token.trim().to_owned();
    let t = decode_token(&token)?;
    // Validate any embedded conversation offer before consuming the single-use
    // network invitation token.
    let offer = match &t.offer {
        Some(o) => Some(Offer::decode(o).map_err(|e| {
            kinded(
                ErrorKind::InvalidInvitation,
                format!("the invitation's conversation offer isn't valid ({e})"),
            )
        })?),
        None => None,
    };
    call(move |chat, client| {
        client.enroll(&token)?;
        let issuer = NodeId(t.issuer_id());
        let deadline = Instant::now() + JOIN_WAIT;
        while !client.peers()?.iter().any(|p| p.node_id == issuer && p.up) {
            if Instant::now() >= deadline {
                return Err(kinded(
                    ErrorKind::IssuerUnreachable,
                    "enrolled, but the link to the issuer didn't come up",
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Some(offer) = &offer {
            chat.accept(offer, client)?;
        }
        Ok(())
    })
}

/// Update an already-joined device's network credential from a `msg1:`
/// invitation without executing any embedded `chat2:` conversation offer.
pub fn reenroll(token: &str) -> Result<()> {
    let token = token.trim().to_owned();
    let t = decode_token(&token)?;
    let app = app()?;
    let mut client = app.node.connect(CHAT)?;
    client.enroll(&token)?;
    let issuer = NodeId(t.issuer_id());
    let deadline = Instant::now() + JOIN_WAIT;
    while !client.peers()?.iter().any(|p| p.node_id == issuer && p.up) {
        if Instant::now() >= deadline {
            app.shared.notify();
            return Err(kinded(
                ErrorKind::IssuerUnreachable,
                "credential updated, but the link to the issuer didn't come up",
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    app.shared.notify();
    Ok(())
}

fn decode_token(token: &str) -> Result<Token> {
    Token::decode(token).map_err(|e| {
        kinded(
            ErrorKind::InvalidInvitation,
            format!("not a valid invitation: check it was copied whole ({e})"),
        )
    })
}

fn decode_offer(offer: &str) -> Result<Offer> {
    Offer::decode(offer).map_err(|e| {
        kinded(
            ErrorKind::InvalidInvitation,
            format!("not a valid conversation offer: check it was copied whole ({e})"),
        )
    })
}

pub fn conversations() -> Result<Vec<Conversation>> {
    query(|chat, _| {
        let me = chat.node_id();
        let last = chat.last_lines()?;
        let statuses = chat.status()?;
        let replaces_map: BTreeMap<GroupTag, Option<GroupTag>> =
            statuses.iter().map(|c| (c.tag, c.replaces_tag)).collect();
        Ok(statuses
            .into_iter()
            .filter(|c| c.superseded_by.is_none())
            .map(|c| {
                // Walk superseded ancestors to collect the full ancestor chain
                // (for multi-hop redirect/notification cleanup) and inherit
                // the latest preview when the current tag has no messages yet.
                let mut cur = Some(c.tag);
                let mut seen = BTreeSet::new();
                let mut resolved_last = None;
                let mut ancestor_tags = Vec::new();
                while let Some(t) = cur {
                    if seen.len() >= 16 || !seen.insert(t) {
                        break;
                    }
                    if t != c.tag {
                        ancestor_tags.push(HEXLOWER.encode(&t.0));
                    }
                    if resolved_last.is_none()
                        && let Some(l) = last.get(&t)
                    {
                        resolved_last = Some(last_message(l.clone(), me));
                    }
                    cur = replaces_map.get(&t).copied().flatten();
                }
                let member_info = c
                    .roster
                    .iter()
                    .map(|id| MemberInfo {
                        id: hex_id(*id),
                        last_active_s: c.member_last_active.get(id).copied().map(i64::from),
                        joined_epoch: c.member_welcome_epoch.get(id).copied(),
                    })
                    .collect();
                let pending_migrations = c
                    .pending_migrations
                    .into_iter()
                    .map(|m| PendingMigration {
                        new_tag: HEXLOWER.encode(&m.new_tag.0),
                        new_admin: hex_id(m.new_admin),
                        from_node: hex_id(m.from_node),
                        from_admin: m.from_node == c.admin,
                        reason: m.reason,
                        received_at_s: i64::from(m.received_at),
                        post_quantum: m.group_type == GroupType::PostQuantum,
                    })
                    .collect();
                let pending_rehome_members =
                    c.pending_rehome_members.into_iter().map(hex_id).collect();
                Conversation {
                    last: resolved_last,
                    id: HEXLOWER.encode(&c.tag.0),
                    name: c.name,
                    avatar: GroupAvatar::from_node(c.avatar),
                    admin: hex_id(c.admin),
                    is_admin: c.admin == me,
                    has_mailbox: !c.mailboxes.is_empty(),
                    mailboxes: c.mailboxes.into_iter().map(hex_id).collect(),
                    unconfirmed_mailboxes: c
                        .unconfirmed_mailboxes
                        .into_iter()
                        .map(hex_id)
                        .collect(),
                    full_refused_mailboxes: c
                        .full_refused_mailboxes
                        .into_iter()
                        .map(hex_id)
                        .collect(),
                    members: c.roster.into_iter().map(hex_id).collect(),
                    member_info,
                    closed: c.closed,
                    out_of_sync: c.out_of_sync,
                    rejoining: c.rejoining,
                    leaving: c.leaving,
                    unacked: c.unacked as u32,
                    not_delivered: c.not_delivered as u32,
                    unread: c.unread as u32,
                    replaces_tag: c.replaces_tag.map(|t| HEXLOWER.encode(&t.0)),
                    ancestor_tags,
                    pending_migrations,
                    pending_rehome_members,
                    last_pcs_at_s: i64::from(c.last_pcs_at),
                    pcs_pending: c.pcs_pending,
                    post_quantum: c.group_type == GroupType::PostQuantum,
                }
            })
            .collect())
    })
}

/// Every conversation asked to join or rejoin with no answer that let this
/// device in, oldest first. [`accept`] asks again; [`delete_conversation`]
/// drops one that was never joined.
pub fn waiting_joins() -> Result<Vec<WaitingJoin>> {
    query(|chat, _| {
        Ok(chat
            .waiting_joins()?
            .into_iter()
            .map(|j| WaitingJoin {
                id: HEXLOWER.encode(&j.tag.0),
                admin: hex_id(j.admin),
                group_full: j.group_full,
            })
            .collect())
    })
}

/// Start a conversation with this node as its admin. Its mailbox is the
/// node that issued this node's credential (results/app_mvp.md §4).
pub fn create(name: &str) -> Result<String> {
    create_with_avatar(name, None, false)
}

/// Start a conversation with an optional shared name and avatar
/// (spec/mls.md §4), as a post-quantum group if `post_quantum` (§1).
pub fn create_with_avatar(
    name: &str,
    avatar: Option<GroupAvatar>,
    post_quantum: bool,
) -> Result<String> {
    let clean = node::chat::clean_group_name(name)?;
    let avatar = GroupAvatar::to_node(avatar)?;
    let group_type = if post_quantum {
        GroupType::PostQuantum
    } else {
        GroupType::Classic
    };
    call(move |chat, client| {
        let Some(issuer) = client.status()?.issuer else {
            return Err(kinded(
                ErrorKind::NotJoined,
                "join a network first: conversations are kept by the issuer's mailbox",
            ));
        };
        let tag = chat.create_with_avatar(&clean, avatar, group_type, vec![issuer], client)?;
        Ok(HEXLOWER.encode(&tag.0))
    })
}

/// Set, change, or clear a conversation's shared name and avatar (admin only,
/// spec/mls.md §4). Returns the trimmed name.
pub fn set_group_meta(conv: &str, name: &str, avatar: Option<GroupAvatar>) -> Result<String> {
    let tag = tag(conv)?;
    let clean = node::chat::clean_group_name(name)?;
    let avatar = GroupAvatar::to_node(avatar)?;
    call(move |chat, client| chat.set_group_meta(tag, &clean, avatar, client))
}

/// Replace a conversation's mailbox list in priority order (admin only,
/// spec/mls.md §4–§5, spec/mailbox.md §3). Each entry is a 32-hex node ID;
/// passing an empty list clears all mailboxes (off-grid mode).
pub fn set_group_mailboxes(conv: &str, mailboxes: Vec<String>) -> Result<()> {
    let tag = tag(conv)?;
    let ids: Vec<NodeId> = mailboxes
        .iter()
        .map(|s| Ok(NodeId(unhex16(s.trim()).context("mailbox node id")?)))
        .collect::<Result<_>>()?;
    call(move |chat, client| chat.set_group_mailboxes(tag, ids, client))
}

/// Re-send `Join` to every listed mailbox and re-broadcast the current
/// `GroupMailboxes` list without bumping its version (admin only,
/// spec/mls.md §4, spec/mailbox.md §3).
pub fn refresh_group_mailboxes(conv: &str) -> Result<()> {
    let tag = tag(conv)?;
    call(move |chat, client| chat.refresh_group_mailboxes(tag, client))
}

/// Clear any full-mailbox refusal notices for `conv` (admin only).
pub fn dismiss_mailbox_full_notices(conv: &str) -> Result<()> {
    let tag = tag(conv)?;
    call(move |chat, _| chat.dismiss_mailbox_full_notices(tag))
}

/// An offer to join conversation `conv`, to share as text or a QR code.
pub fn offer(conv: &str) -> Result<String> {
    let tag = tag(conv)?;
    call(move |chat, _| Ok(chat.offer(tag, OFFER_TTL_S)?.encode()))
}

/// Request a single-use standard-node (`flags = 0`) network invitation
/// (`msg1:…`, spec/enroll.md §7), valid for `ttl_s` seconds (`60..=604_800`).
/// When `conv` is given, embeds a freshly minted `chat2:` conversation offer
/// with the same `ttl_s` so the invitee enrolls onto the network and asks to
/// join that conversation in one scan.
pub fn network_invite(ttl_s: u32, conv: Option<&str>) -> Result<String> {
    node::admin::validate_create_invite(ttl_s, None)?;
    let app = app()?;
    let mut client = app.node.connect(CHAT)?;
    ensure!(
        client.status()?.can_invite,
        "only a network admin may invite new devices"
    );
    let offer = match conv {
        Some(c) => {
            let tag = tag(c)?;
            Some(call(move |chat, _| Ok(chat.offer(tag, ttl_s)?.encode()))?)
        }
        None => None,
    };
    client.remote_invite(ttl_s, offer)
}

/// Ask to join the conversation `offer` is for. If given a combined `msg1:`
/// network invitation that embeds a `chat2:` offer, extracts and accepts only
/// the embedded conversation offer without re-enrolling this device.
pub fn accept(offer: &str) -> Result<()> {
    let trimmed = offer.trim();
    let offer = if trimmed.starts_with("msg1:") {
        let t = decode_token(trimmed)?;
        let embedded = t.offer.ok_or_else(|| {
            kinded(
                ErrorKind::InvalidInvitation,
                "this is a network invitation without a conversation; use Connections → Re-enroll to update your network credential",
            )
        })?;
        decode_offer(&embedded)?
    } else {
        decode_offer(trimmed)?
    };
    call(move |chat, client| chat.accept(&offer, client))
}

pub fn history(conv: &str) -> Result<Vec<Message>> {
    let tag = tag(conv)?;
    let app = app()?;
    let (me, stitched) = run_on_chat(
        &app,
        move |chat, _| Ok((chat.node_id(), chat.stitched_history(tag)?)),
        |_| false,
    )?;
    Ok(stitched
        .into_iter()
        .map(|entry| match entry {
            StitchedLine::Message { origin_tag, line } => {
                message_with_cache(line, me, origin_tag, Some((origin_tag, &app.cache)))
            }
            StitchedLine::Moved {
                new_tag,
                new_admin,
                at,
                ..
            } => {
                let new_hex = HEXLOWER.encode(&new_tag.0);
                Message {
                    from: hex_id(new_admin),
                    mine: new_admin == me,
                    id: format!("moved:{new_hex}"),
                    text: String::new(),
                    attachment: None,
                    at_s: at.into(),
                    delivery: None,
                    attempts: None,
                    meta: None,
                    origin_tag: new_hex,
                    system_divider: Some("moved".to_owned()),
                    reactions: Vec::new(),
                }
            }
        })
        .collect())
}

fn message_with_cache(
    l: Line,
    me: NodeId,
    origin_tag: GroupTag,
    cache: Option<(GroupTag, &media::MediaCache)>,
) -> Message {
    let attachment = l.attachment.map(|a| {
        let blob_id = HEXLOWER.encode(&a.blob_id);
        let local_path = cache
            .and_then(|(tag, c)| c.lookup(ScopedAttachmentKey::new(tag, &a)))
            .map(|p| p.to_string_lossy().into_owned());
        Attachment {
            media_kind: a.media_kind.into(),
            mime: a.mime,
            blob_id,
            plaintext_size: a.plaintext_size,
            ciphertext_size: a.ciphertext_size,
            width: a.width,
            height: a.height,
            duration_ms: a.duration_ms,
            preview: a.preview,
            local_path,
        }
    });
    let meta = l.meta.map(|m| match m {
        DeliveryMeta::Live {
            hops,
            age_ms,
            via,
            transport,
            rssi_dbm,
            snr_qdb,
        } => MessageMeta::Live {
            hops,
            age_ms,
            via: hex_id(via),
            transport: match transport {
                NodeDeliveryTransport::Quic => DeliveryTransport::Quic,
                NodeDeliveryTransport::Lora => DeliveryTransport::Lora,
            },
            rssi_dbm,
            snr_qdb,
        },
        DeliveryMeta::Mailbox { mailbox } => MessageMeta::Mailbox {
            mailbox: hex_id(mailbox),
        },
    });
    let reactions = l
        .reactions
        .into_iter()
        .map(|r| Reaction {
            from: hex_id(r.from),
            mine: r.from == me,
            emoji: r.emoji,
            at_s: r.at.into(),
        })
        .collect();
    Message {
        from: hex_id(l.src),
        mine: l.src == me,
        id: HEXLOWER.encode(&l.id),
        text: l.text,
        attachment,
        at_s: l.at.into(),
        delivery: l.delivery.map(|d: Delivery| d.as_str().to_owned()),
        attempts: l.attempts,
        meta,
        origin_tag: HEXLOWER.encode(&origin_tag.0),
        system_divider: None,
        reactions,
    }
}

#[cfg(test)]
fn message(l: Line, me: NodeId) -> Message {
    message_with_cache(l, me, GroupTag([0; 16]), None)
}

fn last_message(l: Line, me: NodeId) -> LastMessage {
    let raw = if l.text.is_empty() {
        match l.attachment.as_ref().map(|a| a.media_kind) {
            Some(node::chat::MediaKind::Photo) => "[Photo]".to_owned(),
            Some(node::chat::MediaKind::Audio) => "[Voice note]".to_owned(),
            Some(node::chat::MediaKind::Video) => "[Video]".to_owned(),
            None => l.text,
        }
    } else {
        l.text
    };
    let text = match raw.char_indices().nth(PREVIEW_CHARS) {
        Some((i, _)) => format!("{}…", &raw[..i]),
        None => raw,
    };
    LastMessage {
        from: hex_id(l.src),
        mine: l.src == me,
        text,
        at_s: l.at.into(),
    }
}

pub fn send(conv: &str, text: &str) -> Result<()> {
    let tag = tag(conv)?;
    let text = text.to_owned();
    call(move |chat, client| chat.send(tag, &text, client))
}

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Resolve exactly the MLS-authenticated history row shown by the caller.
fn history_attachment(
    app: &App,
    tag: GroupTag,
    sender: &str,
    message_id: &str,
) -> Result<node::chat::AttachmentDescriptor> {
    let src = NodeId(unhex16(sender).context("sender id")?);
    let id = msg_id(message_id)?;
    run_on_chat(app, move |chat, _| chat.attachment(tag, src, id), |_| false)?
        .ok_or_else(|| anyhow!("attachment not found in conversation"))
}

/// Refuse a photo over the size this node takes from another member,
/// before downloading it (spec/media.md §7). The descriptor's size is the
/// one the blob is later held to.
fn check_download_size(desc: &node::chat::AttachmentDescriptor) -> Result<()> {
    ensure!(
        desc.media_kind != node::chat::MediaKind::Photo
            || desc.plaintext_size <= media::RECEIVED_PHOTO_MAX_BYTES,
        "photo is over the {} MiB limit",
        media::RECEIVED_PHOTO_MAX_BYTES >> 20
    );
    Ok(())
}

/// Cache only the bytes authenticated by the descriptor, including when the
/// upload source was a file that may have changed since it was encrypted.
/// When the vault media cache is encrypted, decrypts straight into the
/// `TYCUSMED` stream without writing plaintext to disk (spec/vault.md §4.3).
/// A photo is cached as this node's own encoding of those bytes
/// (spec/media.md §7).
fn cache_ciphertext(
    cache: &media::MediaCache,
    tag: GroupTag,
    desc: &node::chat::AttachmentDescriptor,
    key: ScopedAttachmentKey,
    ciphertext: &Path,
) -> Result<PathBuf> {
    if desc.media_kind == node::chat::MediaKind::Photo {
        // The app draws from the cache with its engine's own decoders, so
        // it gets this node's encoding of the photo, not the received
        // bytes (N46). In memory: at most 4 MiB, checked before the
        // download.
        let mut plain = Vec::new();
        node::blob::decrypt_reader(
            std::io::BufReader::new(std::fs::File::open(ciphertext)?),
            &mut plain,
            &desc.key,
            tag,
            desc.format,
            &desc.blob_id,
            desc.plaintext_size,
            desc.ciphertext_size,
        )?;
        let ours = media::reencode_received_photo(&plain)?;
        return cache.store_bytes(key, "image/jpeg", &ours);
    }
    if cache.is_encrypted() {
        return cache.store_encrypted_stream(
            key,
            &desc.mime,
            u64::from(desc.plaintext_size),
            |writer| {
                node::blob::decrypt_reader(
                    std::io::BufReader::new(std::fs::File::open(ciphertext)?),
                    writer,
                    &desc.key,
                    tag,
                    desc.format,
                    &desc.blob_id,
                    desc.plaintext_size,
                    desc.ciphertext_size,
                )
            },
        );
    }
    let stage = cache.decrypt_tmp_path(key);
    let _cleanup = RemoveOnDrop(stage.clone());
    node::blob::decrypt_reader(
        std::io::BufReader::new(std::fs::File::open(ciphertext)?),
        std::io::BufWriter::new(std::fs::File::create(&stage)?),
        &desc.key,
        tag,
        desc.format,
        &desc.blob_id,
        desc.plaintext_size,
        desc.ciphertext_size,
    )?;
    cache.store_staged(key, &desc.mime, &stage)
}

enum PreparedPayload {
    Bytes(Vec<u8>),
    File(PathBuf),
}

struct PreparedAttachment {
    media_kind: node::chat::MediaKind,
    mime: &'static str,
    payload: PreparedPayload,
    width: u16,
    height: u16,
    duration_ms: u32,
    preview: Vec<u8>,
    noun: &'static str,
}

fn upload_and_send_attachment(
    conv: &str,
    caption: &str,
    noun: &'static str,
    noun_plural: &'static str,
    prepare: impl FnOnce() -> Result<PreparedAttachment>,
) -> Result<()> {
    let tag = tag(conv)?;
    let caption = caption.trim().to_owned();
    ensure!(
        caption.len() <= node::chat::envelope::MAX_CAPTION_LEN,
        "caption too long ({} bytes; maximum is {} bytes)",
        caption.len(),
        node::chat::envelope::MAX_CAPTION_LEN
    );
    let app = app()?;
    let conv_status = run_on_chat(
        &app,
        move |chat, _| Ok(chat.status()?.into_iter().find(|c| c.tag == tag)),
        |_| false,
    )?
    .ok_or_else(|| anyhow!("no such conversation"))?;
    ensure!(!conv_status.closed, "conversation closed");
    ensure!(!conv_status.leaving, "leaving this conversation");
    ensure!(
        !conv_status.mailboxes.is_empty(),
        "{noun_plural} require a conversation with a home server"
    );

    let prepared = prepare()?;
    let key = node::blob::generate_key();
    let suffix: [u8; 16] = rand::random();
    let tmp_path = app.cache.upload_tmp_path(&HEXLOWER.encode(&suffix));
    let _cleanup = RemoveOnDrop(tmp_path.clone());
    let meta = match &prepared.payload {
        PreparedPayload::Bytes(bytes) => {
            let (ciphertext, meta) = node::blob::encrypt_bytes(bytes, &key, tag)?;
            std::fs::write(&tmp_path, &ciphertext)?;
            meta
        }
        PreparedPayload::File(src_path) => {
            let src = std::fs::File::open(src_path)?;
            let dst = std::fs::File::create(&tmp_path)?;
            node::blob::encrypt_reader(
                std::io::BufReader::new(src),
                std::io::BufWriter::new(dst),
                &key,
                tag,
            )?
        }
    };
    let blob_id = meta.blob_id;
    let desc = node::chat::AttachmentDescriptor {
        format: meta.format,
        media_kind: prepared.media_kind,
        mime: prepared.mime.to_owned(),
        blob_id,
        key,
        plaintext_size: meta.plaintext_size,
        ciphertext_size: meta.ciphertext_size,
        width: prepared.width,
        height: prepared.height,
        duration_ms: prepared.duration_ms,
        preview: prepared.preview,
        caption,
    };
    let scoped = ScopedAttachmentKey::new(tag, &desc);
    let _transfer = app.transfers.begin(tag, blob_id, scoped)?;

    app.transfers.set(
        scoped,
        MediaTransfer {
            state: MediaTransferState::Uploading,
            bytes_done: 0,
            bytes_total: meta.ciphertext_size,
            local_path: None,
            error: None,
        },
    );
    app.shared.notify();

    let mut client = app.node.connect(CHAT)?;
    if let Err(e) = client.blob_put(tag, blob_id, &tmp_path) {
        let msg = format!("{e:#}");
        app.transfers.set(
            scoped,
            MediaTransfer {
                state: MediaTransferState::Failed,
                bytes_done: 0,
                bytes_total: meta.ciphertext_size,
                local_path: None,
                error: Some(msg),
            },
        );
        app.shared.notify();
        return Err(e);
    }

    let mut last_notified = 0u32;
    loop {
        let st = client.blob_status(tag, blob_id)?;
        match st.state {
            node::app::BlobTransferState::Running => {
                app.transfers.set(
                    scoped,
                    MediaTransfer {
                        state: MediaTransferState::Uploading,
                        bytes_done: st.bytes_done,
                        bytes_total: st.bytes_total.max(meta.ciphertext_size),
                        local_path: None,
                        error: None,
                    },
                );
                if st.bytes_done.saturating_sub(last_notified) >= 65_536 {
                    last_notified = st.bytes_done;
                    app.shared.notify();
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            node::app::BlobTransferState::Done => break,
            node::app::BlobTransferState::Failed => {
                let err = st.error.unwrap_or_else(|| format!("{noun} upload failed"));
                app.transfers.set(
                    scoped,
                    MediaTransfer {
                        state: MediaTransferState::Failed,
                        bytes_done: st.bytes_done,
                        bytes_total: st.bytes_total,
                        local_path: None,
                        error: Some(err.clone()),
                    },
                );
                app.shared.notify();
                bail!("{err}");
            }
            node::app::BlobTransferState::Cancelled | node::app::BlobTransferState::Unknown => {
                app.transfers.clear(scoped);
                app.shared.notify();
                bail!("{noun} upload cancelled");
            }
        }
    }

    match &prepared.payload {
        PreparedPayload::Bytes(bytes) => {
            app.cache.store_bytes(scoped, prepared.mime, bytes)?;
        }
        PreparedPayload::File(_) => {
            cache_ciphertext(&app.cache, tag, &desc, scoped, &tmp_path)?;
        }
    }
    run_on_chat(
        &app,
        move |chat, c| chat.send_attachment(tag, &desc, c).map(|_| ()),
        |_| true,
    )?;
    app.transfers.clear(scoped);
    app.shared.notify();
    let _ = prepared.noun;
    Ok(())
}

/// Process, encrypt, upload, and publish a photo to conversation `conv`
/// (spec/media.md §1–§3, §6–§7):
/// 1. Validates the conversation is active and has at least one mailbox.
/// 2. Applies EXIF orientation, strips all metadata, downscales longest edge
///    to <= 2048 px, compresses JPEG to <= 2 MiB, and computes a ThumbHash.
/// 3. Encrypts with a fresh random 32-byte ChaCha20-Poly1305 key, uploads over
///    `msg-blob/1` via `BlobPut`, saves the decrypted copy into the local LRU
///    cache, and publishes `Plain::Attachment`.
pub fn send_photo(conv: &str, source_path: &str, caption: &str) -> Result<()> {
    upload_and_send_attachment(conv, caption, "photo", "photos", || {
        let prepared = media::prepare_photo(Path::new(source_path))?;
        Ok(PreparedAttachment {
            media_kind: node::chat::MediaKind::Photo,
            mime: prepared.mime,
            payload: PreparedPayload::Bytes(prepared.bytes),
            width: prepared.width,
            height: prepared.height,
            duration_ms: 0,
            preview: prepared.thumbhash,
            noun: "photo",
        })
    })
}

/// Encode a recorded WAV voice note to mono 24 kbps Ogg/Opus, compute its
/// 32-bar waveform preview, encrypt, upload over `msg-blob/1`, cache locally,
/// and publish `Plain::Attachment` to conversation `conv` (spec/media.md §3, §7).
pub fn send_voice_note(conv: &str, source_path: &str, caption: &str) -> Result<()> {
    upload_and_send_attachment(conv, caption, "voice note", "voice notes", || {
        let prepared = media::prepare_voice_note(Path::new(source_path))?;
        Ok(PreparedAttachment {
            media_kind: node::chat::MediaKind::Audio,
            mime: prepared.mime,
            payload: PreparedPayload::Bytes(prepared.bytes),
            width: 0,
            height: 0,
            duration_ms: prepared.duration_ms,
            preview: prepared.waveform,
            noun: "voice note",
        })
    })
}

/// Validate a client-transcoded H.264/AAC MP4 video (`<= 25 MiB`), compute its
/// ThumbHash preview from `poster_path`, stream-encrypt with chunked
/// ChaCha20-Poly1305, upload over `msg-blob/1`, cache locally, and publish
/// `Plain::Attachment` to conversation `conv` (spec/media.md §3, §7).
pub fn send_video(
    conv: &str,
    video_path: &str,
    poster_path: Option<&str>,
    width: u16,
    height: u16,
    duration_ms: u32,
    caption: &str,
) -> Result<()> {
    upload_and_send_attachment(conv, caption, "video", "videos", || {
        let prepared = media::prepare_video(
            Path::new(video_path),
            poster_path.map(Path::new),
            width,
            height,
            duration_ms,
        )?;
        Ok(PreparedAttachment {
            media_kind: node::chat::MediaKind::Video,
            mime: prepared.mime,
            payload: PreparedPayload::File(prepared.path),
            width: prepared.width,
            height: prepared.height,
            duration_ms: prepared.duration_ms,
            preview: prepared.thumbhash,
            noun: "video",
        })
    })
}

/// Decode a cached Ogg/Opus voice note at `source_path` into a temporary
/// PCM WAV file under `media_cache/tmp/` for platforms whose native player
/// does not decode `.ogg` (iOS `AVPlayer`). Reuses an existing decoded temp
/// file when already present.
pub fn decode_audio_wav(source_path: &str) -> Result<String> {
    let app = app()?;
    ensure!(
        !app.vault_encrypted,
        "use audio_stream_url when the local vault is active"
    );
    let src = Path::new(source_path);
    let key = media::playback_cache_key(src);
    let dst = app.cache.playback_wav_path(&key);
    if dst.is_file() {
        return Ok(dst.to_string_lossy().into_owned());
    }
    let nonce: [u8; 16] = rand::random();
    let stage = app
        .cache
        .playback_wav_path(&format!("{key}-{}.stage", HEXLOWER.encode(&nonce)));
    let res = media::decode_ogg_opus_to_wav(src, &stage).and_then(|()| {
        std::fs::rename(&stage, &dst)?;
        Ok(())
    });
    if let Err(e) = res {
        let _ = std::fs::remove_file(&stage);
        return Err(e);
    }
    Ok(dst.to_string_lossy().into_owned())
}

/// Decrypt a cached photo or voice-note attachment into memory without writing
/// plaintext to disk (spec/vault.md §4.3).
pub fn read_attachment_bytes(conv: &str, sender: &str, message_id: &str) -> Result<Vec<u8>> {
    let tag = tag(conv)?;
    let app = app()?;
    let desc = history_attachment(&app, tag, sender, message_id)?;
    let scoped = ScopedAttachmentKey::new(tag, &desc);
    app.cache.read_bytes(scoped)
}

/// Return a playback target for a cached video attachment: an authenticated
/// loopback HTTP Range URL (`http://127.0.0.1:<port>/<token>/<digest>.mp4`)
/// when the vault is active, or the local file path in unencrypted mode
/// (spec/vault.md §4.3). Never log the returned URL.
pub fn video_stream_url(conv: &str, sender: &str, message_id: &str) -> Result<String> {
    let tag = tag(conv)?;
    let app = app()?;
    let desc = history_attachment(&app, tag, sender, message_id)?;
    let scoped = ScopedAttachmentKey::new(tag, &desc);
    let path = app
        .cache
        .touch(scoped)
        .ok_or_else(|| anyhow!("video attachment is not cached locally"))?;
    if let Some(srv) = &app.media_server {
        return srv.url_for_digest(scoped.as_bytes());
    }
    Ok(path.to_string_lossy().into_owned())
}

/// Return a playback target for a cached voice-note attachment: an
/// authenticated loopback HTTP Range URL (`…/<digest>.wav` when `decode_wav`
/// is `true`, else `…/<digest>.ogg`) when the vault is active so zero
/// plaintext audio ever touches flash (spec/vault.md §4.3), or a local file
/// path in unencrypted mode. Never log the returned URL.
pub fn audio_stream_url(
    conv: &str,
    sender: &str,
    message_id: &str,
    decode_wav: bool,
) -> Result<String> {
    let tag = tag(conv)?;
    let app = app()?;
    let desc = history_attachment(&app, tag, sender, message_id)?;
    let scoped = ScopedAttachmentKey::new(tag, &desc);
    let path = app
        .cache
        .touch(scoped)
        .ok_or_else(|| anyhow!("audio attachment is not cached locally"))?;
    if let Some(srv) = &app.media_server {
        return srv.url_for_audio(scoped.as_bytes(), decode_wav);
    }
    let path_str = path.to_string_lossy().into_owned();
    if decode_wav {
        decode_audio_wav(&path_str)
    } else {
        Ok(path_str)
    }
}

/// Materialize a temporary decrypted copy of a cached attachment strictly for
/// an explicit user Share / Save export (swept on startup and Cold Lock,
/// spec/vault.md §4.3).
pub fn export_attachment_for_share(conv: &str, sender: &str, message_id: &str) -> Result<String> {
    let tag = tag(conv)?;
    let app = app()?;
    let desc = history_attachment(&app, tag, sender, message_id)?;
    let scoped = ScopedAttachmentKey::new(tag, &desc);
    let path = app.cache.export_temp_file(scoped, &desc.mime)?;
    Ok(path.to_string_lossy().into_owned())
}

/// Download and decrypt the attachment on a history row, resuming a partial
/// ciphertext download when available. Return its scoped plaintext path.
pub fn download_attachment(conv: &str, sender: &str, message_id: &str) -> Result<String> {
    let tag = tag(conv)?;
    let app = app()?;
    let desc = history_attachment(&app, tag, sender, message_id)?;
    let scoped = ScopedAttachmentKey::new(tag, &desc);
    let id = desc.blob_id;
    let _transfer = app.transfers.begin(tag, id, scoped)?;
    if let Some(existing) = app.cache.touch(scoped) {
        return Ok(existing.to_string_lossy().into_owned());
    }
    check_download_size(&desc)?;
    let closed_or_superseded = run_on_chat(
        &app,
        move |chat, _| {
            Ok(chat
                .status()?
                .into_iter()
                .find(|c| c.tag == tag)
                .is_some_and(|c| c.closed || c.superseded_by.is_some()))
        },
        |_| false,
    )?;
    ensure!(
        !closed_or_superseded,
        "media from a closed or earlier group is no longer available to download"
    );
    let dl_tmp = app.cache.download_tmp_path(scoped);
    app.transfers.set(
        scoped,
        MediaTransfer {
            state: MediaTransferState::Downloading,
            bytes_done: 0,
            bytes_total: desc.ciphertext_size,
            local_path: None,
            error: None,
        },
    );
    app.shared.notify();

    let mut client = app.node.connect(CHAT)?;
    if let Err(e) = client.blob_get(tag, id, &dl_tmp) {
        let err = format!("{e:#}");
        app.transfers.set(
            scoped,
            MediaTransfer {
                state: MediaTransferState::Failed,
                bytes_done: 0,
                bytes_total: desc.ciphertext_size,
                local_path: None,
                error: Some(err),
            },
        );
        app.shared.notify();
        return Err(e);
    }

    let mut last_notified = 0u32;
    loop {
        let st = client.blob_status(tag, id)?;
        // Abort and delete partial temp file whenever the mailbox reports a
        // blob size that disagrees with the authenticated descriptor (N16).
        if st.bytes_total > 0 && st.bytes_total != desc.ciphertext_size {
            if st.state == node::app::BlobTransferState::Running {
                let _ = client.blob_cancel(tag, id);
            }
            let _ = std::fs::remove_file(&dl_tmp);
            let err = format!(
                "attachment size mismatch: mailbox reported {} bytes, expected {}",
                st.bytes_total, desc.ciphertext_size
            );
            app.transfers.set(
                scoped,
                MediaTransfer {
                    state: MediaTransferState::Failed,
                    bytes_done: 0,
                    bytes_total: desc.ciphertext_size,
                    local_path: None,
                    error: Some(err.clone()),
                },
            );
            app.shared.notify();
            bail!("{err}");
        }
        match st.state {
            node::app::BlobTransferState::Running => {
                app.transfers.set(
                    scoped,
                    MediaTransfer {
                        state: MediaTransferState::Downloading,
                        bytes_done: st.bytes_done,
                        bytes_total: st.bytes_total.max(desc.ciphertext_size),
                        local_path: None,
                        error: None,
                    },
                );
                if st.bytes_done.saturating_sub(last_notified) >= 65_536 {
                    last_notified = st.bytes_done;
                    app.shared.notify();
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            node::app::BlobTransferState::Done => break,
            node::app::BlobTransferState::Failed => {
                let err = st.error.unwrap_or_else(|| "download failed".into());
                app.transfers.set(
                    scoped,
                    MediaTransfer {
                        state: MediaTransferState::Failed,
                        bytes_done: st.bytes_done,
                        bytes_total: st.bytes_total.max(desc.ciphertext_size),
                        local_path: None,
                        error: Some(err.clone()),
                    },
                );
                app.shared.notify();
                bail!("{err}");
            }
            node::app::BlobTransferState::Cancelled | node::app::BlobTransferState::Unknown => {
                app.transfers.clear(scoped);
                app.shared.notify();
                bail!("download cancelled");
            }
        }
    }

    match cache_ciphertext(&app.cache, tag, &desc, scoped, &dl_tmp) {
        Ok(final_path) => {
            let _ = std::fs::remove_file(&dl_tmp);
            let local = final_path.to_string_lossy().into_owned();
            app.transfers.clear(scoped);
            app.shared.notify();
            Ok(local)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&dl_tmp);
            let err = format!("{e:#}");
            app.transfers.set(
                scoped,
                MediaTransfer {
                    state: MediaTransferState::Failed,
                    bytes_done: 0,
                    bytes_total: desc.ciphertext_size,
                    local_path: None,
                    error: Some(err),
                },
            );
            app.shared.notify();
            Err(e)
        }
    }
}

/// Current transfer status or cached plaintext for this attachment's history row.
pub fn attachment_status(conv: &str, sender: &str, message_id: &str) -> Result<MediaTransfer> {
    let tag = tag(conv)?;
    let app = app()?;
    let desc = history_attachment(&app, tag, sender, message_id)?;
    let key = ScopedAttachmentKey::new(tag, &desc);
    if let Some(p) = app.cache.lookup(key) {
        return Ok(MediaTransfer {
            state: MediaTransferState::Done,
            bytes_done: desc.ciphertext_size,
            bytes_total: desc.ciphertext_size,
            local_path: Some(p.to_string_lossy().into_owned()),
            error: None,
        });
    }
    Ok(app.transfers.get(key))
}

/// Cancel the transfer owned by this row's authenticated descriptor.
pub fn cancel_attachment(conv: &str, sender: &str, message_id: &str) -> Result<()> {
    let tag = tag(conv)?;
    let app = app()?;
    let desc = history_attachment(&app, tag, sender, message_id)?;
    let key = ScopedAttachmentKey::new(tag, &desc);
    app.transfers.cancel_if_active(tag, desc.blob_id, key, || {
        app.node.connect(CHAT)?.blob_cancel(tag, desc.blob_id)
    })?;
    app.shared.notify();
    Ok(())
}

/// Current size, file count, and ceiling of the decrypted local media cache.
pub fn media_cache_stats() -> Result<MediaCacheStats> {
    app()?.cache.stats()
}

/// Remove all cached decrypted media files from this device.
pub fn media_cache_clear() -> Result<()> {
    let app = app()?;
    let res = app.cache.clear();
    if let Some(srv) = &app.media_server {
        srv.clear_wav_cache();
    }
    res?;
    app.shared.notify();
    Ok(())
}

/// Current auto-download preference (`AnyIp`, `WifiOnly`, or `Manual`).
pub fn media_auto_download() -> Result<AutoDownloadPolicy> {
    Ok(media::load_auto_download(&app()?.data))
}

/// Update auto-download preference and notify listeners.
pub fn set_media_auto_download(policy: AutoDownloadPolicy) -> Result<()> {
    let app = app()?;
    media::save_auto_download(&app.data, policy)?;
    app.shared.notify();
    Ok(())
}

fn msg_id(msg: &str) -> Result<[u8; 8]> {
    HEXLOWER
        .decode(msg.as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("message id: 16 hex digits"))
}

/// Send a message that was not delivered again.
pub fn retry(conv: &str, msg: &str) -> Result<()> {
    let tag = tag(conv)?;
    let id = msg_id(msg)?;
    call(move |chat, client| chat.retry(tag, id, client))
}

/// Set, replace, or remove (`emoji == ""`) this device's emoji reaction on
/// message `(from, msg)` in conversation `conv` (spec/mls.md §4). A change is
/// announced only when the stored reaction actually changed.
pub fn react(conv: &str, from: &str, msg: &str, emoji: &str) -> Result<()> {
    let tag = tag(conv)?;
    let src = NodeId(unhex16(from).context("sender id")?);
    let id = msg_id(msg)?;
    let emoji = emoji.to_owned();
    run_on_chat(
        app()?.as_ref(),
        move |chat, client| chat.react(tag, src, id, &emoji, client),
        |r| matches!(r, Ok(true)),
    )
    .map(|_| ())
}

/// Remove a message from this device's local history. A change is announced
/// only when a row was removed.
pub fn delete_message(conv: &str, from: &str, msg: &str) -> Result<()> {
    let tag = tag(conv)?;
    let src = NodeId(unhex16(from).context("sender id")?);
    let id = msg_id(msg)?;
    run_on_chat(
        app()?.as_ref(),
        move |chat, _| chat.delete_message(tag, src, id),
        |r| matches!(r, Ok(true)),
    )
    .map(|_| ())
}

/// Mark everything in conversation `conv` so far as read: its
/// [`Conversation::unread`] drops to 0. A change is announced only when
/// the mark moved, so a UI may call it on every change it sees and settle.
pub fn mark_read(conv: &str) -> Result<()> {
    let tag = tag(conv)?;
    run_on_chat(
        app()?.as_ref(),
        move |chat, _| chat.mark_read(tag),
        |r| matches!(r, Ok(true)),
    )
    .map(|_| ())
}

pub fn leave(conv: &str) -> Result<()> {
    let tag = tag(conv)?;
    call(move |chat, client| chat.leave(tag, client))
}

/// Delete conversation `conv`: if admin, dissolves the group (removes all
/// members, revokes members and mailboxes, unsubscribes) and wipes local
/// state; if non-admin, proposes leaving if active, unsubscribes, and wipes
/// local state (spec/mls.md §6).
pub fn delete_conversation(conv: &str) -> Result<()> {
    let tag = tag(conv)?;
    call(move |chat, client| chat.delete_conversation(tag, client))
}

/// As the conversation's admin, remove `member`.
pub fn remove(conv: &str, member: &str) -> Result<()> {
    let tag = tag(conv)?;
    let member = NodeId(unhex16(member).context("member id")?);
    call(move |chat, client| chat.remove(tag, member, client))
}

/// Join a conversation again after missing a commit for good.
pub fn rejoin(conv: &str) -> Result<()> {
    let tag = tag(conv)?;
    call(move |chat, client| chat.rejoin(tag, client))
}

/// Rotate this device's MLS leaf encryption key for `conv` (post-compromise
/// security, spec/mls.md §6). Members send (or idempotently re-send) a unicast
/// `UpdateProposal` to the admin; the admin commits any staged member updates
/// together with its own `UpdatePath`, or commits an admin-only `UpdatePath`.
pub fn rotate_key(conv: &str) -> Result<()> {
    let tag = tag(conv)?;
    call(move |chat, client| chat.rotate_key(tag, client))
}

/// Re-home `old_tag` into a fresh `GroupTag` administered by this node
/// (spec/mls.md §5). For active groups, pass `recipients: None` to invite the
/// live MLS roster automatically; for restored-admin archived groups, pass
/// explicit confirmed `recipients`. The new group has the old one's type, or is
/// post-quantum if `post_quantum` (§1). Returns the new conversation tag (hex).
pub fn rehome_conversation(
    old_tag: &str,
    recipients: Option<Vec<String>>,
    post_quantum: bool,
) -> Result<String> {
    let old = tag(old_tag)?;
    let parsed_recipients = recipients
        .map(|list| {
            list.iter()
                .map(|s| Ok(NodeId(unhex16(s.trim()).context("recipient id")?)))
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    call(move |chat, client| {
        let new_tag = chat.rehome_conversation_as(
            post_quantum.then_some(GroupType::PostQuantum),
            old,
            None,
            parsed_recipients.as_deref(),
            None,
            client,
        )?;
        Ok(HEXLOWER.encode(&new_tag.0))
    })
}

/// Accept a received migration notice `(old_tag, new_tag)` (spec/mls.md §5).
/// Leaves `old_tag` active until `new_tag`'s `Welcome` arrives.
pub fn accept_migration(old_tag: &str, new_tag: &str) -> Result<()> {
    let old = tag(old_tag)?;
    let new = tag(new_tag)?;
    call(move |chat, client| chat.accept_migration(old, new, client))
}

/// Dismiss a received migration notice locally so it no longer surfaces.
pub fn dismiss_migration(old_tag: &str, new_tag: &str) -> Result<bool> {
    let old = tag(old_tag)?;
    let new = tag(new_tag)?;
    run_on_chat(
        app()?.as_ref(),
        move |chat, _| chat.dismiss_migration(old, new),
        |r| matches!(r, Ok(true)),
    )
}

/// Re-send unicast `MigrateOffer` notices for re-homed conversation `conv` to
/// every old-roster member still waiting to move over. Returns the count sent.
pub fn resend_migration_offers(conv: &str) -> Result<u32> {
    let t = tag(conv)?;
    let sent = call(move |chat, client| chat.resend_migration_offers(t, client))?;
    Ok(u32::try_from(sent).unwrap_or(u32::MAX))
}

pub fn peers() -> Result<Vec<Peer>> {
    query(|_, client| {
        Ok(client
            .peers()?
            .into_iter()
            .map(|p| Peer {
                id: hex_id(p.node_id),
                name: p.name,
                up: p.up,
            })
            .collect())
    })
}

pub fn status() -> Result<Status> {
    let app = app()?;
    let sync_error = app.shared.sync_error.lock().expect("sync error").clone();
    let cfg = NodeConfig::load(&app.data.join("node.conf"))?;
    query(move |chat, client| {
        let st = client.status()?;
        Ok(Status {
            issuer: st.issuer.map(hex_id),
            issuer_route: issuer_route(st.issuer, &st.routes),
            can_invite: st.can_invite,
            links_up: st.links_up.iter().map(|l| l.name.clone()).collect(),
            held: chat.held()?,
            sync_error,
            dropped: chat.dropped()?,
            interfaces: interface_states(&cfg, st.links_up, st.radio),
        })
    })
}

/// The next hop of the route to `issuer` among `routes` (destination,
/// next hop).
fn issuer_route(issuer: Option<NodeId>, routes: &[(NodeId, NodeId)]) -> Option<String> {
    let issuer = issuer?;
    routes
        .iter()
        .find(|(dest, _)| *dest == issuer)
        .map(|&(_, hop)| hex_id(hop))
}

/// Each interface of `cfg` with its state, from the node's: the links
/// `up`, and its radios' states. A radio line the node doesn't run yet (it
/// is being added) is left out.
fn interface_states(
    cfg: &NodeConfig,
    up: Vec<node::app::LinkUp>,
    mut radios: BTreeMap<String, node::app::RadioStats>,
) -> Vec<InterfaceStatus> {
    cfg.interfaces
        .iter()
        .filter_map(|i| {
            let name = i.id().to_string();
            let state = match i {
                Interface::Quic(_) => InterfaceState::Quic {
                    links_up: up
                        .iter()
                        .filter(|l| l.iface == name)
                        .map(|l| l.name.clone())
                        .collect(),
                },
                Interface::Lora(l) => {
                    let r = radios.remove(&name)?;
                    InterfaceState::Radio {
                        on: !l.off,
                        running: r.boot.is_some(),
                        boot: r.boot,
                        neighbors: r.neighbors.into_iter().map(hex_id).collect(),
                        collisions: r
                            .collisions
                            .into_iter()
                            .map(|(n, hellos)| Collision {
                                node: hex_id(n),
                                hellos,
                            })
                            .collect(),
                        last_error: r.last_error,
                    }
                }
            };
            Some(InterfaceStatus { name, state })
        })
        .collect()
}

/// The radio media this node holds: from the network it enrolled in.
pub fn radio_media() -> Result<Vec<Medium>> {
    Ok(held_media()?.iter().map(medium).collect())
}

/// The saved interfaces: the node's configuration's interface lines, in
/// order.
pub fn interfaces() -> Result<Vec<InterfaceConfig>> {
    let app = app()?;
    let cfg = NodeConfig::load(&app.data.join("node.conf"))?;
    let (media, addrs) = held_media_and_addrs()?;
    cfg.interfaces
        .iter()
        .map(|i| interface_config(i, &media, addrs.get(i.id().as_str()).copied()))
        .collect()
}

/// A free uniformly random 2-byte address on `medium` avoiding local
/// interfaces already on `medium` (spec/link.md, Conventions). For the add
/// form to suggest before adding.
pub fn suggest_addr(medium: &str) -> Result<u16> {
    let app = app()?;
    let _g = app.conf.lock().expect("conf");
    let (_, addrs) = held_media_and_addrs()?;
    let cfg = NodeConfig::load(&app.data.join("node.conf"))?;
    free_addr(&cfg, medium, &addrs)
}

/// Add a radio interface named `name`: an RNode the application reaches
/// over `transport` as `device`, on `medium` (one the node holds), at
/// transmit power `txp`, with optional static address override `addr` (or
/// `None` to draw a uniformly random ephemeral address on each fresh start;
/// spec/link.md, Conventions). It is written to the node's configuration and
/// applies at once (spec/app.md §8, Adding and removing): the node waits for
/// a stream attached to it ([`radio_attach`]). While another radio on its
/// medium is on, it is saved off (at most one is on per medium), and the
/// result says so.
pub fn interface_add(
    name: &str,
    transport: Transport,
    device: &str,
    medium: &str,
    txp: u8,
    addr: Option<u16>,
) -> Result<InterfaceConfig> {
    let app = app()?;
    let _g = app.conf.lock().expect("conf");
    let (media, addrs) = held_media_and_addrs()?;
    if media.is_empty() {
        return Err(kinded(
            ErrorKind::NotJoined,
            "join a network that has a radio medium first",
        ));
    }
    let mut cfg = NodeConfig::load(&app.data.join("node.conf"))?;
    let l = LoraInterface {
        id: InterfaceId::new(name)?,
        device: LoraDevice::App(format!("{}:{device}", transport.prefix())),
        txp,
        addr,
        medium: medium.to_owned(),
        overrides: RadioOverrides::default(),
        // Saved off while another radio on its medium is on: at most one
        // is on per medium (spec/app.md §8).
        off: cfg.lora_interfaces().any(|o| o.medium == medium && !o.off),
        cost: None,
        hello_s: None,
    };
    cfg.interfaces.push(Interface::Lora(l.clone()));
    write_conf(&app, &cfg, &media, &addrs)?;
    app.node.add_radio(l.clone())?;
    let active_addr = match l.addr {
        Some(a) => Some(a),
        None => held_media_and_addrs()?.1.get(name).copied(),
    };
    interface_config(&Interface::Lora(l), &media, active_addr)
}

/// Set radio interface `name` to `settings`: written to the node's
/// configuration and applied at once (spec/app.md §8, Changing its
/// settings), all in one change. Started, it stops, ending its stream, and
/// starts again once a stream is attached, unless it is turned off.
pub fn interface_set(name: &str, settings: InterfaceSettings) -> Result<InterfaceConfig> {
    let app = app()?;
    let _g = app.conf.lock().expect("conf");
    let (media, addrs) = held_media_and_addrs()?;
    let mut cfg = NodeConfig::load(&app.data.join("node.conf"))?;
    let active_addr = addrs.get(name).copied();
    let l = set_line(&mut cfg, name, &settings, &media, active_addr)?;
    write_conf(&app, &cfg, &media, &addrs)?;
    app.node.set_radio(l.clone())?;
    let reported_addr = match l.addr {
        Some(a) => Some(a),
        None => held_media_and_addrs()?.1.get(name).copied(),
    };
    interface_config(&Interface::Lora(l), &media, reported_addr)
}

/// Remove radio interface `name` (spec/app.md §8, Adding and removing):
/// the node removes it, ending its stream, and then its line goes
/// from the configuration. Refused while it alone reaches a neighbor
/// messages are owed to: turn it off instead.
pub fn interface_remove(name: &str) -> Result<()> {
    let app = app()?;
    let _g = app.conf.lock().expect("conf");
    let (media, addrs) = held_media_and_addrs()?;
    let id = InterfaceId::new(name)?;
    // The node ends the stream as it removes the interface; one it refuses
    // to remove keeps its stream.
    app.node.remove_radio(&id)?;
    app.attached.lock().expect("radio").remove(name);
    let mut cfg = NodeConfig::load(&app.data.join("node.conf"))?;
    cfg.interfaces.retain(|i| *i.id() != id);
    write_conf(&app, &cfg, &media, &addrs)
}

/// Attach the RNode the application reaches as radio interface `name`'s
/// device (spec/app.md §8): give each byte it sends to [`radio_push`], and
/// send it each one passed to `out`, which is called on a thread of its
/// own. The node takes the stream when its retry delay allows, and the
/// interface starts once the RNode is configured.
///
/// The stream ends when it is detached ([`radio_detach`], or another is
/// attached to the interface), or when the node ends it: a try that failed
/// on it, the interface stopped, or it was removed. Then `out` is dropped,
/// which says so (a Dart stream closes); attach again, as after
/// reconnecting. An error if the node has no such `lora app` interface.
pub fn radio_attach(name: &str, out: impl Fn(Vec<u8>) + Send + 'static) -> Result<()> {
    let app = app()?;
    // Held throughout: the node's stream and `attached` stay the same one.
    let mut attached = app.attached.lock().expect("radio");
    let (writer, mut reader) = app.node.attach_radio(&InterfaceId::new(name)?)?;
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    std::thread::Builder::new()
        .name(format!("radio-out-{name}"))
        .spawn(move || {
            let mut buf = [0; 1024];
            while !s.load(Ordering::Relaxed) {
                match reader.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => out(buf[..n].to_vec()),
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => return,
                }
            }
        })?;
    attached.insert(name.to_owned(), Attached { writer, stop });
    Ok(())
}

/// Bytes radio interface `name`'s RNode sent, for its attached stream.
pub fn radio_push(name: &str, bytes: &[u8]) -> Result<()> {
    let app = app()?;
    let mut g = app.attached.lock().expect("radio");
    let a = g
        .get_mut(name)
        .ok_or_else(|| anyhow!("no radio is attached to {name}"))?;
    if let Err(e) = a.writer.write_all(bytes) {
        // End the output callback too, even if the daemon has not yet taken
        // this attachment. The app will attach a fresh byte stream.
        g.remove(name);
        return Err(e).with_context(|| format!("the radio stream of {name} ended: attach again"));
    }
    Ok(())
}

/// Detach radio interface `name`'s stream (the application lost the
/// RNode): the interface stops.
pub fn radio_detach(name: &str) -> Result<()> {
    app()?.attached.lock().expect("radio").remove(name);
    Ok(())
}

fn held_media() -> Result<Vec<(String, node::invite::RadioParams)>> {
    query(|_, client| Ok(client.status()?.media))
}

#[allow(clippy::type_complexity)]
fn held_media_and_addrs() -> Result<(
    Vec<(String, node::invite::RadioParams)>,
    BTreeMap<String, u16>,
)> {
    query(|_, client| {
        let st = client.status()?;
        let addrs = st
            .radio
            .into_iter()
            .filter_map(|(name, stats)| stats.addr.map(|a| (name, a)))
            .collect();
        Ok((st.media, addrs))
    })
}

fn medium((name, p): &(String, node::invite::RadioParams)) -> Medium {
    Medium {
        name: name.clone(),
        frequency_hz: p.frequency_hz,
        bandwidth_hz: p.bandwidth_hz,
        spreading_factor: p.spreading_factor,
        coding_rate: p.coding_rate,
        duty: p.duty_fraction(),
    }
}

fn params(p: &node::invite::RadioParams) -> RadioParams {
    RadioParams {
        frequency_hz: p.frequency_hz,
        bandwidth_hz: p.bandwidth_hz,
        spreading_factor: p.spreading_factor,
        coding_rate: p.coding_rate,
        duty: p.duty_fraction(),
    }
}

/// Interface line `i` as a saved interface, its radio on a medium among
/// `media`, using its active address from the daemon when `l.addr` is `None`.
fn interface_config(
    i: &Interface,
    media: &[(String, node::invite::RadioParams)],
    active_addr: Option<u16>,
) -> Result<InterfaceConfig> {
    let kind = match i {
        Interface::Quic(q) => InterfaceKind::Quic {
            listen: q.listen.to_string(),
            cost: q.cost,
        },
        Interface::Lora(l) => {
            let LoraDevice::App(binding) = &l.device else {
                bail!(
                    "interface {}: its RNode is on serial port {}, not one the app reaches",
                    l.id,
                    l.device
                );
            };
            let (transport, device) = match binding.split_once(':') {
                Some(("ble", d)) => (Transport::Ble, d),
                Some(("usb", d)) => (Transport::Usb, d),
                _ => bail!("interface {}: binding {binding} is not ble: or usb:", l.id),
            };
            let m = media.iter().find(|(n, _)| *n == l.medium).ok_or_else(|| {
                anyhow!(
                    "interface {} is on medium {}, which this node doesn't hold",
                    l.id,
                    l.medium
                )
            })?;
            InterfaceKind::Rnode {
                transport,
                device: device.to_owned(),
                on: !l.off,
                medium: medium(m),
                params: params(&l.overrides.apply(&m.1)),
                overridden: !l.overrides.is_empty(),
                txp: l.txp,
                addr: l.addr.or(active_addr).ok_or_else(|| {
                    anyhow!("interface {} has no configured or active address", l.id)
                })?,
            }
        }
    };
    Ok(InterfaceConfig {
        name: i.id().to_string(),
        kind,
    })
}

/// A free uniformly random 2-byte address on `medium`, avoiding both
/// explicitly configured addresses and active ephemeral addresses of local
/// interfaces on `medium` (spec/link.md, Conventions).
fn free_addr(cfg: &NodeConfig, medium: &str, active: &BTreeMap<String, u16>) -> Result<u16> {
    let used: Vec<u16> = cfg
        .lora_interfaces()
        .filter(|l| l.medium == medium)
        .filter_map(|l| l.addr.or_else(|| active.get(l.id.as_str()).copied()))
        .collect();
    random_free_addr(&used)
}

/// Set radio interface `name`'s line in `cfg` to `s`, on a medium among
/// `media`: the line as it is now. Preserves ephemeral (`addr: None`) mode when
/// the interface had no explicit address and `s.addr` matches its current
/// `active_addr`.
fn set_line(
    cfg: &mut NodeConfig,
    name: &str,
    s: &InterfaceSettings,
    media: &[(String, node::invite::RadioParams)],
    active_addr: Option<u16>,
) -> Result<LoraInterface> {
    let (_, m) = media
        .iter()
        .find(|(n, _)| *n == s.medium)
        .ok_or_else(|| anyhow!("this node holds no radio medium {}", s.medium))?;
    let overrides = overrides(m, &s.params)?;
    let l = cfg
        .interfaces
        .iter_mut()
        .find_map(|i| match i {
            Interface::Lora(l) if l.id.as_str() == name => Some(l),
            _ => None,
        })
        .ok_or_else(|| anyhow!("this node has no radio interface {name}"))?;
    l.txp = s.txp;
    l.addr = if l.addr.is_none() && active_addr == Some(s.addr) {
        None
    } else {
        Some(s.addr)
    };
    l.medium = s.medium.clone();
    l.overrides = overrides;
    l.off = !s.on;
    Ok(l.clone())
}

/// The overrides that make medium parameters `m` into `want`: each that
/// differs.
fn overrides(m: &node::invite::RadioParams, want: &RadioParams) -> Result<RadioOverrides> {
    let units = want.duty * f64::from(DUTY_UNIT);
    ensure!(
        units.is_finite() && (1.0..=f64::from(DUTY_UNIT)).contains(&units.round()),
        "duty {} must be above 0 and at most 1",
        want.duty
    );
    let duty = units.round() as u16;
    let differs = |a, b| (a != b).then_some(a);
    Ok(RadioOverrides {
        frequency_hz: differs(want.frequency_hz, m.frequency_hz),
        bandwidth_hz: differs(want.bandwidth_hz, m.bandwidth_hz),
        spreading_factor: (want.spreading_factor != m.spreading_factor)
            .then_some(want.spreading_factor),
        coding_rate: (want.coding_rate != m.coding_rate).then_some(want.coding_rate),
        duty: (duty != m.duty).then_some(duty),
    })
}

/// Check `cfg` as the node will (its lines, and each radio resolved on
/// `media`, which only names the media: their keys are the node's), and
/// put it in place of the node's configuration, durably (a phone may lose
/// power at any time, and a node without its configuration doesn't
/// start). A change is written before it is applied to the running node,
/// so that a crash between the two applies it at the next start; a
/// removal is applied first, since the node may refuse it.
fn write_conf(
    app: &App,
    cfg: &NodeConfig,
    media: &[(String, node::invite::RadioParams)],
    active_addrs: &BTreeMap<String, u16>,
) -> Result<()> {
    let text = cfg.render();
    let held: Vec<node::invite::Medium> = media
        .iter()
        .map(|(name, radio)| node::invite::Medium {
            name: name.clone(),
            key: [0; 32],
            radio: *radio,
        })
        .collect();
    let parsed = NodeConfig::parse(&text)?;
    parsed.resolve_lora(&held)?;
    // Reject explicit addresses that collide with another local interface's
    // live ephemeral address on the same medium before overwriting `node.conf`.
    let lora: Vec<&LoraInterface> = parsed.lora_interfaces().collect();
    for l in &lora {
        let Some(a) = l.addr else { continue };
        for o in &lora {
            if o.id == l.id || o.medium != l.medium {
                continue;
            }
            let other_addr = o.addr.or_else(|| active_addrs.get(o.id.as_str()).copied());
            ensure!(
                other_addr != Some(a),
                "interfaces {} and {} share address {a} on medium {}",
                o.id,
                l.id,
                l.medium
            );
        }
    }
    write_atomically(&app.data.join("node.conf"), &text)
}

/// Put `text` in place of the file at `path`, durably: written to
/// `<path>.tmp` with the file's permissions, synced, renamed over it, and
/// the directory synced, so a crash leaves the old file or the new one.
fn write_atomically(path: &Path, text: &str) -> Result<()> {
    let mut name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} names no file", path.display()))?
        .to_owned();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let mut f = std::fs::File::create(&tmp)?;
    if let Ok(m) = std::fs::metadata(path) {
        f.set_permissions(m.permissions())?;
    }
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Load the app's node configuration; one at an older version than this
/// build's is written again, rendered at this build's version, once it
/// has loaded. The app owns the file, so this is its writer's job, not a
/// node writing back what it read.
fn load_conf(path: &Path) -> Result<NodeConfig> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let cfg = NodeConfig::parse(&text)?;
    if node::config::stated_version(&text)? < node::config::CONFIG_VERSION {
        write_atomically(path, &cfg.render())?;
    }
    Ok(cfg)
}

fn hex_id(n: NodeId) -> String {
    HEXLOWER.encode(&n.0)
}

fn tag(s: &str) -> Result<GroupTag> {
    Ok(GroupTag(unhex16(s).context("conversation id")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What app-core writes (a new phone's file, and `write_conf`'s
    /// render) states this build's version, so loading it rewrites
    /// nothing; and it reads back as written.
    #[test]
    fn the_app_writes_node_conf_at_this_builds_version() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        init(&Paths { data: data.clone() }, "p").unwrap();
        let path = data.join("node.conf");
        let first = std::fs::read_to_string(&path).unwrap();
        assert!(first.starts_with("version 1\n"), "{first}");
        let mut cfg = NodeConfig::load(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
        // As `write_conf` writes it, with a saved radio interface.
        cfg = NodeConfig::parse(&format!(
            "{}interface phone lora app ble:6F1C txp 14 medium eu off\n",
            cfg.render()
        ))
        .unwrap();
        write_atomically(&path, &cfg.render()).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(NodeConfig::load(&path).unwrap().render(), cfg.render());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), written);
        assert!(written.starts_with("version 1\n"));
    }

    /// A floor file (no version line, as the phone holds) comes out of the
    /// app's startup load rendered at this build's version: the version
    /// line, and an otherwise equivalent configuration. A current one is
    /// left as it is.
    #[test]
    fn startup_rewrites_an_older_file_at_this_builds_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.conf");
        let floor = format!("{BASE}interface phone lora app ble:6F1C txp 14 medium eu off\n");
        std::fs::write(&path, &floor).unwrap();
        let cfg = load_conf(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("version 1\n"), "{text}");
        assert_eq!(text, cfg.render());
        assert_eq!(
            NodeConfig::parse(&text).unwrap().render(),
            NodeConfig::parse(&floor).unwrap().render()
        );
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        load_conf(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );
    }

    const BASE: &str = "name p\ninterface quic0 quic [::]:0\nunicast_receiver chat\n";

    fn text_line(src: NodeId, text: &str, at: u32) -> Line {
        Line {
            src,
            id: [7; 8],
            text: text.into(),
            attachment: None,
            at,
            delivery: None,
            attempts: None,
            meta: None,
            reactions: Vec::new(),
        }
    }

    #[test]
    fn a_message_keeps_its_time() {
        let (me, other) = (NodeId([1; 16]), NodeId([2; 16]));
        let m = message(text_line(other, "hi", 1_800_000_000), me);
        assert_eq!(
            (m.at_s, m.mine, m.text.as_str()),
            (1_800_000_000, false, "hi")
        );
        assert_eq!(m.from, hex_id(other));
        assert!(message(text_line(me, "hi", 0), me).mine);
    }

    #[test]
    fn a_message_maps_reactions_with_mine_flag() {
        let (me, bob) = (NodeId([1; 16]), NodeId([2; 16]));
        let mut l = text_line(bob, "hi", 1_800_000_000);
        l.reactions = vec![
            node::chat::Reaction {
                from: bob,
                emoji: "👍".into(),
                at: 1_800_000_010,
            },
            node::chat::Reaction {
                from: me,
                emoji: "❤️".into(),
                at: 1_800_000_020,
            },
        ];
        let m = message(l, me);
        assert_eq!(
            m.reactions,
            vec![
                Reaction {
                    from: hex_id(bob),
                    mine: false,
                    emoji: "👍".into(),
                    at_s: 1_800_000_010,
                },
                Reaction {
                    from: hex_id(me),
                    mine: true,
                    emoji: "❤️".into(),
                    at_s: 1_800_000_020,
                },
            ]
        );
    }

    /// A finished download: `plain` encrypted as a blob of `kind`, then
    /// taken into `cache` as [`download_attachment`] does.
    fn download_into(
        cache: &media::MediaCache,
        dir: &Path,
        kind: node::chat::MediaKind,
        plain: &[u8],
    ) -> (ScopedAttachmentKey, Result<PathBuf>) {
        let tag = GroupTag([1; 16]);
        let key = [4; 32];
        let (cipher, blob) = node::blob::encrypt_bytes(plain, &key, tag).unwrap();
        let desc = node::chat::AttachmentDescriptor {
            format: blob.format,
            media_kind: kind,
            mime: "image/png".into(),
            blob_id: blob.blob_id,
            key,
            plaintext_size: blob.plaintext_size,
            ciphertext_size: blob.ciphertext_size,
            width: 1,
            height: 1,
            duration_ms: 0,
            preview: vec![],
            caption: String::new(),
        };
        let file = dir.join("download.tmp");
        std::fs::write(&file, cipher).unwrap();
        let scoped = ScopedAttachmentKey::new(tag, &desc);
        (scoped, cache_ciphertext(cache, tag, &desc, scoped, &file))
    }

    /// N46: the app decodes what it draws at full pixel size with its
    /// engine's own parsers, so a downloaded photo reaches the cache only as
    /// this node's encoding of it.
    #[test]
    fn a_downloaded_photo_is_cached_as_our_own_encoding() {
        let encoded = |w: u32, h: u32, format| {
            let mut out = std::io::Cursor::new(Vec::new());
            image::RgbImage::new(w, h)
                .write_to(&mut out, format)
                .unwrap();
            out.into_inner()
        };
        let plain_dir = tempfile::tempdir().unwrap();
        let enc_dir = tempfile::tempdir().unwrap();
        let caches = [
            media::MediaCache::open(plain_dir.path(), 1 << 20).unwrap(),
            media::MediaCache::open_encrypted(
                enc_dir.path(),
                1 << 20,
                zeroize::Zeroizing::new([7; 32]),
            )
            .unwrap(),
        ];
        for cache in &caches {
            let tmp = tempfile::tempdir().unwrap();
            let photo = node::chat::MediaKind::Photo;
            let received = encoded(4096, 8, image::ImageFormat::Jpeg);
            let (key, res) = download_into(cache, tmp.path(), photo, &received);
            let path = res.expect("a photo");
            let cached = cache.read_bytes(key).unwrap();
            assert!(cached.starts_with(&[0xff, 0xd8, 0xff]), "a JPEG");
            assert_ne!(cached, received);
            let img = image::load_from_memory(&cached).unwrap();
            assert_eq!(
                (img.width(), img.height()),
                (2048, 4),
                "scaled to the sender's limit"
            );
            if !cache.is_encrypted() {
                assert_eq!(path.extension().unwrap(), "jpg");
            }

            let png = encoded(8, 8, image::ImageFormat::Png);
            let (key, res) = download_into(cache, tmp.path(), photo, &png);
            res.expect_err("not a JPEG");
            assert_eq!(cache.touch(key), None, "nothing cached");

            // Only a photo: the app draws no other kind as an image, and
            // any other is cached as received.
            let video = node::chat::MediaKind::Video;
            let (key, res) = download_into(cache, tmp.path(), video, &received);
            res.expect("not a photo");
            assert_eq!(cache.read_bytes(key).unwrap(), received);

            // Legacy format 0x01 unpadded attachments remain decryptable and cacheable.
            let tag = GroupTag([1; 16]);
            let blob_key = [5; 32];
            let (ct_v1, meta_v1) = node::blob::encrypt_bytes_with_format(
                &received,
                &blob_key,
                tag,
                node::blob::BLOB_FORMAT_V1,
            )
            .unwrap();
            let desc_v1 = node::chat::AttachmentDescriptor {
                format: meta_v1.format,
                media_kind: video,
                mime: "video/mp4".into(),
                blob_id: meta_v1.blob_id,
                key: blob_key,
                plaintext_size: meta_v1.plaintext_size,
                ciphertext_size: meta_v1.ciphertext_size,
                width: 1,
                height: 1,
                duration_ms: 0,
                preview: vec![],
                caption: String::new(),
            };
            let v1_file = tmp.path().join("download_v1.tmp");
            std::fs::write(&v1_file, ct_v1).unwrap();
            let v1_scoped = ScopedAttachmentKey::new(tag, &desc_v1);
            cache_ciphertext(cache, tag, &desc_v1, v1_scoped, &v1_file)
                .expect("legacy format 0x01 attachment decrypts and caches");
            assert_eq!(cache.read_bytes(v1_scoped).unwrap(), received);

            // Format 0x02 blob with a non-zero padding byte is rejected and leaves nothing cached.
            let mut bad_plain = vec![0u8; node::blob::MIN_PADDED_PLAIN_LEN as usize];
            bad_plain[..16].fill(0x42);
            bad_plain[16] = 0x01; // non-zero padding byte
            let bad_ct = node::blob::encrypt_chunk(
                &blob_key,
                tag,
                node::blob::BLOB_FORMAT_V2,
                0,
                true,
                &bad_plain,
            )
            .unwrap();
            let bad_id: [u8; 32] = {
                use sha2::Digest as _;
                sha2::Sha256::digest(&bad_ct).into()
            };
            let bad_desc = node::chat::AttachmentDescriptor {
                format: node::chat::ATTACHMENT_FORMAT_V2,
                media_kind: video,
                mime: "video/mp4".into(),
                blob_id: bad_id,
                key: blob_key,
                plaintext_size: 16,
                ciphertext_size: bad_ct.len() as u32,
                width: 1,
                height: 1,
                duration_ms: 0,
                preview: vec![],
                caption: String::new(),
            };
            let bad_file = tmp.path().join("download_bad_pad.tmp");
            std::fs::write(&bad_file, bad_ct).unwrap();
            let bad_scoped = ScopedAttachmentKey::new(tag, &bad_desc);
            assert!(cache_ciphertext(cache, tag, &bad_desc, bad_scoped, &bad_file).is_err());
            assert_eq!(
                cache.touch(bad_scoped),
                None,
                "nothing cached on bad padding"
            );
        }
    }

    #[test]
    fn a_photo_over_the_receive_limit_is_not_downloaded() {
        let desc = |media_kind, plaintext_size| node::chat::AttachmentDescriptor {
            format: node::chat::ATTACHMENT_FORMAT_V2,
            media_kind,
            mime: "image/jpeg".into(),
            blob_id: [3; 32],
            key: [4; 32],
            plaintext_size,
            ciphertext_size: 0,
            width: 1,
            height: 1,
            duration_ms: 0,
            preview: vec![],
            caption: String::new(),
        };
        let (photo, video) = (node::chat::MediaKind::Photo, node::chat::MediaKind::Video);
        check_download_size(&desc(photo, 4 << 20)).unwrap();
        check_download_size(&desc(photo, (4 << 20) + 1)).unwrap_err();
        check_download_size(&desc(video, 25 << 20)).unwrap();
    }

    #[test]
    fn history_only_links_plaintext_for_the_matching_conversation_and_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let cache = media::MediaCache::open(dir.path(), 1024).unwrap();
        let tag = GroupTag([1; 16]);
        let sender = NodeId([2; 16]);
        let desc = node::chat::AttachmentDescriptor {
            format: node::chat::ATTACHMENT_FORMAT_V1,
            media_kind: node::chat::MediaKind::Photo,
            mime: "image/png".into(),
            blob_id: [3; 32],
            key: [4; 32],
            plaintext_size: 3,
            ciphertext_size: 19,
            width: 1,
            height: 1,
            duration_ms: 0,
            preview: vec![],
            caption: String::new(),
        };
        let path = cache
            .store_bytes(ScopedAttachmentKey::new(tag, &desc), &desc.mime, b"abc")
            .unwrap();
        let mut row = text_line(sender, "", 42);
        row.attachment = Some(desc);
        let rendered_path = |row, tag| {
            message_with_cache(row, sender, tag, Some((tag, &cache)))
                .attachment
                .unwrap()
                .local_path
        };
        assert_eq!(rendered_path(row.clone(), tag).as_deref(), path.to_str());
        assert_eq!(rendered_path(row.clone(), GroupTag([2; 16])), None);
        row.attachment.as_mut().unwrap().caption = "another description".into();
        assert_eq!(rendered_path(row, tag), None);
    }

    /// The preview is the whole text up to its limit, else that many
    /// characters (not bytes) and an ellipsis; it says whose and when.
    #[test]
    fn the_last_message_is_a_short_preview() {
        let (me, other) = (NodeId([1; 16]), NodeId([2; 16]));
        let l = last_message(text_line(other, "short", 42), me);
        assert_eq!(
            l,
            LastMessage {
                from: hex_id(other),
                mine: false,
                text: "short".into(),
                at_s: 42,
            }
        );
        let exact = "é".repeat(PREVIEW_CHARS);
        assert_eq!(last_message(text_line(me, &exact, 0), me).text, exact);
        let long = format!("{exact}ü and more");
        let l = last_message(text_line(me, &long, 0), me);
        assert!(l.mine);
        assert_eq!(l.text, format!("{exact}…"));

        // Captionless attachments fall back to a media label; captioned ones use the caption.
        for (kind, want) in [
            (node::chat::MediaKind::Photo, "[Photo]"),
            (node::chat::MediaKind::Audio, "[Voice note]"),
            (node::chat::MediaKind::Video, "[Video]"),
        ] {
            let mut line = text_line(other, "", 77);
            line.attachment = Some(node::chat::AttachmentDescriptor {
                format: node::chat::ATTACHMENT_FORMAT_V1,
                media_kind: kind,
                mime: "image/webp".into(),
                blob_id: [1; 32],
                key: [2; 32],
                plaintext_size: 10,
                ciphertext_size: 26,
                width: 100,
                height: 100,
                duration_ms: 0,
                preview: Vec::new(),
                caption: String::new(),
            });
            assert_eq!(last_message(line.clone(), me).text, want);
            line.text = "look!".into();
            assert_eq!(last_message(line, me).text, "look!");
        }
    }

    #[test]
    fn errors_carry_their_kind() {
        assert_eq!(
            error_kind(&decode_token("tycus1:nope").unwrap_err()),
            ErrorKind::InvalidInvitation
        );
        let e = decode_offer("chat2:nope").unwrap_err();
        assert_eq!(error_kind(&e), ErrorKind::InvalidInvitation);
        assert!(
            format!("{e}").starts_with("not a valid conversation offer"),
            "{e}"
        );
        // Through context added on the way up.
        let e = kinded(ErrorKind::NotJoined, "join a network first").context("creating");
        assert_eq!(error_kind(&e), ErrorKind::NotJoined);
        assert_eq!(
            error_kind(&anyhow!("no such conversation")),
            ErrorKind::Other
        );
    }

    #[test]
    fn issuer_route_is_the_next_hop_to_the_issuer() {
        let (issuer, relay, other) = (NodeId([1; 16]), NodeId([2; 16]), NodeId([3; 16]));
        let routes = [(other, other), (issuer, relay)];
        assert_eq!(issuer_route(Some(issuer), &routes), Some(hex_id(relay)));
        assert_eq!(issuer_route(Some(issuer), &routes[..1]), None);
        assert_eq!(issuer_route(None, &routes), None);
    }

    fn air() -> node::invite::RadioParams {
        node::invite::RadioParams {
            frequency_hz: 869_525_000,
            bandwidth_hz: 125_000,
            spreading_factor: 9,
            coding_rate: 5,
            duty: 100,
        }
    }

    fn line(name: &str, binding: &str, addr: Option<u16>) -> Interface {
        Interface::Lora(LoraInterface {
            id: InterfaceId::new(name).unwrap(),
            device: LoraDevice::App(binding.into()),
            txp: 14,
            addr,
            medium: "air".into(),
            overrides: RadioOverrides::default(),
            off: false,
            cost: None,
            hello_s: None,
        })
    }

    /// The lines read back as saved interfaces: QUIC, and radios by their
    /// binding, with their effective parameters.
    #[test]
    fn lines_are_saved_interfaces() {
        let media = vec![("air".to_owned(), air())];
        let cfg = NodeConfig::parse(BASE).unwrap();
        let q = interface_config(&cfg.interfaces[0], &media, None).unwrap();
        assert_eq!(
            q,
            InterfaceConfig {
                name: "quic0".into(),
                kind: InterfaceKind::Quic {
                    listen: "[::]:0".into(),
                    cost: 10
                }
            }
        );
        let mut usb = line("rnode-usb", "usb:239a:8029:E2A1", None);
        let Interface::Lora(l) = &mut usb else {
            unreachable!()
        };
        l.overrides.spreading_factor = Some(7);
        l.off = true;
        let r = interface_config(&usb, &media, Some(0x1111)).unwrap();
        let InterfaceKind::Rnode {
            transport,
            device,
            on,
            medium,
            params,
            overridden,
            txp,
            addr,
        } = r.kind
        else {
            panic!("a radio")
        };
        assert_eq!(
            (transport, device.as_str(), on, txp, addr),
            (Transport::Usb, "239a:8029:E2A1", false, 14, 0x1111)
        );
        assert_eq!((medium.spreading_factor, params.spreading_factor), (9, 7));
        assert_eq!((params.frequency_hz, params.duty), (869_525_000, 0.01));
        assert!(overridden);
        let e = format!(
            "{:#}",
            interface_config(&line("x", "tcp:1", None), &media, None).unwrap_err()
        );
        assert!(e.contains("not ble: or usb:"), "{e}");
        let e = format!(
            "{:#}",
            interface_config(&line("x", "ble:1", None), &[], None).unwrap_err()
        );
        assert!(e.contains("doesn't hold"), "{e}");
    }

    /// Settings keep as overrides only the parameters that differ from
    /// the medium's; the medium's own reset them.
    #[test]
    fn settings_write_overrides_where_they_differ() {
        let media = vec![("air".to_owned(), air())];
        let mut cfg = NodeConfig::parse(BASE).unwrap();
        cfg.interfaces.push(line("r", "ble:1", Some(7)));
        let mut s = InterfaceSettings {
            txp: 10,
            addr: 9,
            medium: "air".into(),
            params: params(&air()),
            on: true,
        };
        let l = set_line(&mut cfg, "r", &s, &media, Some(7)).unwrap();
        assert!(l.overrides.is_empty());
        assert_eq!((l.txp, l.addr, l.off), (10, Some(9), false));
        s.params.spreading_factor = 7;
        s.params.duty = 0.0125;
        s.on = false;
        let l = set_line(&mut cfg, "r", &s, &media, Some(9)).unwrap();
        assert_eq!(
            l.overrides,
            RadioOverrides {
                spreading_factor: Some(7),
                duty: Some(125),
                ..RadioOverrides::default()
            }
        );
        assert!(l.off);
        assert!(
            cfg.render().contains(
                "interface r lora app ble:1 txp 10 addr 9 medium air sf 7 duty 0.0125 off\n"
            ),
            "{}",
            cfg.render()
        );
        // Ephemeral (`addr: None`) stays ephemeral when `s.addr` matches the
        // active ephemeral address, and pins `Some(...)` only when changed.
        cfg.interfaces.push(line("e", "ble:2", None));
        let mut e_settings = InterfaceSettings {
            txp: 12,
            addr: 0x3333,
            medium: "air".into(),
            params: params(&air()),
            on: false,
        };
        let l = set_line(&mut cfg, "e", &e_settings, &media, Some(0x3333)).unwrap();
        assert_eq!(l.addr, None);
        e_settings.addr = 0x4444;
        let l = set_line(&mut cfg, "e", &e_settings, &media, Some(0x3333)).unwrap();
        assert_eq!(l.addr, Some(0x4444));
        s.params.duty = 0.0;
        let e = format!(
            "{:#}",
            set_line(&mut cfg, "r", &s, &media, Some(9)).unwrap_err()
        );
        assert!(e.contains("above 0"), "{e}");
        s.params.duty = 0.01;
        s.medium = "nope".into();
        let e = format!(
            "{:#}",
            set_line(&mut cfg, "r", &s, &media, Some(9)).unwrap_err()
        );
        assert!(e.contains("no radio medium nope"), "{e}");
        s.medium = "air".into();
        let e = format!(
            "{:#}",
            set_line(&mut cfg, "q", &s, &media, None).unwrap_err()
        );
        assert!(e.contains("no radio interface q"), "{e}");
    }

    /// A new interface gets a uniformly random free address avoiding other
    /// local interfaces on the same medium (explicit or active ephemeral).
    #[test]
    fn a_new_interface_gets_a_free_address() {
        let mut cfg = NodeConfig::parse(BASE).unwrap();
        let mut active = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for _ in 0..8 {
            seen.insert(free_addr(&cfg, "air", &active).unwrap());
        }
        assert!(seen.len() > 1, "free_addr should draw randomly");
        cfg.interfaces.push(line("a", "ble:1", None));
        active.insert("a".to_owned(), 0x1111);
        cfg.interfaces.push(line("b", "ble:2", Some(0x2222)));
        for _ in 0..100 {
            let a = free_addr(&cfg, "air", &active).unwrap();
            assert_ne!(a, 0x1111);
            assert_ne!(a, 0x2222);
        }
        assert!(free_addr(&cfg, "other", &active).is_ok());
    }

    #[test]
    fn node_name_is_derived_from_display_name() {
        assert_eq!(node_name_from_display("Ana's Pixel"), "ana-s-pixel");
        assert_eq!(node_name_from_display("  Bob!  "), "bob");
        assert_eq!(node_name_from_display("my#node 2"), "my-node-2");
        assert_eq!(node_name_from_display("日本"), "device");
        assert_eq!(node_name_from_display("---"), "device");
        let long = node_name_from_display(&format!("{} tail", "a".repeat(31)));
        assert!(long.len() <= 32);
        assert!(!long.ends_with('-'));
    }

    #[test]
    fn msg_id_requires_16_lowercase_hex_digits() {
        assert_eq!(
            msg_id("0123456789abcdef").unwrap(),
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        assert!(msg_id("0123").is_err());
        assert!(msg_id("0123456789ABCDEF").is_err());
        assert!(msg_id("zzzzzzzzzzzzzzzz").is_err());
    }

    #[test]
    fn group_avatar_roundtrips_with_node_type() {
        assert_eq!(
            GroupAvatar::to_node(None).unwrap(),
            node::chat::GroupAvatar::None
        );
        assert_eq!(GroupAvatar::from_node(node::chat::GroupAvatar::None), None);
        let icon = GroupAvatar {
            color: 3,
            emoji: None,
            icon: Some(5),
        };
        let node_icon = GroupAvatar::to_node(Some(icon.clone())).unwrap();
        assert_eq!(
            node_icon,
            node::chat::GroupAvatar::Icon { color: 3, icon: 5 }
        );
        assert_eq!(GroupAvatar::from_node(node_icon), Some(icon));

        let emoji = GroupAvatar {
            color: 2,
            emoji: Some("🏕️".into()),
            icon: None,
        };
        let node_emoji = GroupAvatar::to_node(Some(emoji.clone())).unwrap();
        assert_eq!(
            node_emoji,
            node::chat::GroupAvatar::Emoji {
                color: 2,
                emoji: "🏕️".into(),
            }
        );
        assert_eq!(GroupAvatar::from_node(node_emoji), Some(emoji));

        // Both emoji and icon is rejected.
        assert!(
            GroupAvatar::to_node(Some(GroupAvatar {
                color: 1,
                emoji: Some("🏕️".into()),
                icon: Some(2),
            }))
            .is_err()
        );
    }

    struct MockPushTransport {
        issuer_up: bool,
        fail_register: bool,
        issuer_checks: usize,
        registers: Vec<(String, String, Vec<GroupTag>)>,
        unregisters: usize,
    }

    impl MockPushTransport {
        fn new(issuer_up: bool) -> Self {
            Self {
                issuer_up,
                fail_register: false,
                issuer_checks: 0,
                registers: Vec::new(),
                unregisters: 0,
            }
        }
    }

    impl PushTransport for MockPushTransport {
        fn issuer_is_up(&mut self) -> Result<bool> {
            self.issuer_checks += 1;
            Ok(self.issuer_up)
        }

        fn push_register(&mut self, url: String, token: String, tags: Vec<GroupTag>) -> Result<()> {
            self.registers.push((url, token, tags));
            if self.fail_register {
                bail!("push disabled")
            }
            Ok(())
        }

        fn push_unregister(&mut self) -> Result<()> {
            self.unregisters += 1;
            Ok(())
        }
    }

    #[test]
    fn push_worker_offline_does_not_spin_and_syncs_on_issuer_up() {
        let mut st = PushWorkerState::default();
        let mut tx = MockPushTransport::new(false);
        let t0 = Instant::now();
        let tag = GroupTag([0x11; 16]);

        st.on_set(
            &mut tx,
            "https://push.example.com/u".into(),
            "token_0123456789abcdef".into(),
            vec![tag],
            t0,
        )
        .unwrap();
        assert!(tx.registers.is_empty());
        assert!(
            !st.is_registered_and_synced(),
            "offline worker has not been acknowledged by the issuer yet"
        );
        assert!(
            st.next_retry_at.is_none(),
            "offline worker must sleep at 0 Hz with no retry timer"
        );

        // Issuer comes up -> status_changed triggers immediate sync.
        tx.issuer_up = true;
        st.on_status_changed(&mut tx, vec![tag], t0 + Duration::from_secs(1));
        assert_eq!(tx.registers.len(), 1);
        assert!(st.is_registered_and_synced());
        assert!(st.next_retry_at.is_none());

        // Subsequent unchanged status/tag notifications do zero IPC/register calls.
        let checks_before = tx.issuer_checks;
        st.on_tags_changed(&mut tx, vec![tag], t0 + Duration::from_secs(2));
        st.on_status_changed(&mut tx, vec![tag], t0 + Duration::from_secs(3));
        assert_eq!(tx.issuer_checks, checks_before);
        assert_eq!(tx.registers.len(), 1);
    }

    #[test]
    fn push_worker_respects_backoff_and_clears_timer_when_offline() {
        let mut st = PushWorkerState::default();
        let mut tx = MockPushTransport::new(true);
        tx.fail_register = true;
        let t0 = Instant::now();
        let t1 = GroupTag([0x11; 16]);
        let t2 = GroupTag([0x22; 16]);

        assert!(
            st.on_set(
                &mut tx,
                "https://push.example.com/u".into(),
                "token_0123456789abcdef".into(),
                vec![t1],
                t0,
            )
            .is_err()
        );
        assert_eq!(tx.registers.len(), 1);
        assert!(!st.is_registered_and_synced());
        assert_eq!(st.backoff, PUSH_BACKOFF_MIN);
        assert_eq!(st.next_retry_at, Some(t0 + PUSH_BACKOFF_MIN));

        // Unchanged tags or unrelated status_seq bumps while issuer stays up MUST NOT bypass backoff.
        st.on_tags_changed(&mut tx, vec![t1], t0 + Duration::from_secs(1));
        st.on_status_changed(&mut tx, vec![t1], t0 + Duration::from_secs(2));
        assert_eq!(tx.registers.len(), 1);

        // Once retry_due fires, worker retries and doubles backoff.
        st.on_retry_due(&mut tx, t0 + PUSH_BACKOFF_MIN);
        assert_eq!(tx.registers.len(), 2);
        assert_eq!(st.backoff, PUSH_BACKOFF_MIN * 2);

        // Going offline clears retry timer so worker stops spinning while offline.
        tx.issuer_up = false;
        st.on_status_changed(
            &mut tx,
            vec![t1],
            t0 + PUSH_BACKOFF_MIN + Duration::from_secs(1),
        );
        assert!(st.next_retry_at.is_none());

        // Coming back online retries immediately and succeeds once server allows it.
        tx.issuer_up = true;
        tx.fail_register = false;
        st.on_status_changed(
            &mut tx,
            vec![t1, t2],
            t0 + PUSH_BACKOFF_MIN + Duration::from_secs(2),
        );
        assert_eq!(tx.registers.len(), 3);
        assert_eq!(tx.registers[2].2, vec![t1, t2]);
        assert!(st.is_registered_and_synced());

        // Clear unregisters cleanly.
        st.on_clear(&mut tx);
        assert_eq!(tx.unregisters, 1);
        assert!(st.desired.is_none());
        assert!(!st.is_registered_and_synced());
    }

    #[test]
    fn chat_loop_reconnects_after_client_transport_error() {
        struct StopGuard;
        impl Drop for StopGuard {
            fn drop(&mut self) {
                let _ = stop();
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let _guard = StopGuard;
        let node_dir = dir.path().join("node");
        start(node_dir.to_str().unwrap(), "phone").unwrap();
        assert!(status().is_ok());

        // Inject a broken client into the live chat loop (simulating a
        // transport error closing the socketpair) and verify the failed call
        // closes it while the very next call transparently reconnects.
        let injected_err = query(|_, client| {
            let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
            let broken = Client::from_stream(ours, CHAT)?;
            drop(theirs);
            *client = broken;
            let res = client.peers();
            assert!(client.is_closed());
            res
        });
        assert!(injected_err.is_err());

        // Subsequent UI calls must recover automatically without restarting the node.
        assert!(status().is_ok());
        assert!(peers().is_ok());
        stop().unwrap();
    }
}
