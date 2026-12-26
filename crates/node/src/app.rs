//! Local application API over a Unix socket: length-prefixed postcard
//! frames (spec/app.md). The first frame names the application; every
//! request after it is that application's. Deliveries form an acknowledged
//! inbox per application: `Next` returns its oldest unacknowledged message
//! and keeps returning it until `Ack`.

use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use mesh_core::msg::{Capability, Right};
use mesh_core::{GroupTag, Metrics, MsgId, NodeId};
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

pub const MAX_FRAME: usize = 1 << 20;

/// Longest application name, in bytes (spec/app.md §7).
pub const MAX_APP_NAME: usize = 64;

/// Maximum mailboxes a single group may list (spec/mailbox.md §1, spec/mls.md §4).
pub const MAX_GROUP_MAILBOXES: usize = 8;

/// Whether `name` may name an application: 1 to [`MAX_APP_NAME`] bytes.
pub fn check_app_name(name: &str) -> Result<()> {
    ensure!(
        (1..=MAX_APP_NAME).contains(&name.len()),
        "an application name is 1 to {MAX_APP_NAME} bytes"
    );
    Ok(())
}

/// Validate a group's mailbox list for `Subscribe`, `SetMailboxes`, and
/// backup import (spec/app.md §4, spec/backup.md §5): at most
/// [`MAX_GROUP_MAILBOXES`] distinct node ids, excluding `self_id`.
pub fn check_mailboxes(mailboxes: &[NodeId], self_id: NodeId) -> Result<()> {
    ensure!(
        mailboxes.len() <= MAX_GROUP_MAILBOXES,
        "a group may list at most {MAX_GROUP_MAILBOXES} mailboxes (got {})",
        mailboxes.len()
    );
    for (i, &mb) in mailboxes.iter().enumerate() {
        ensure!(
            mb != self_id,
            "a node cannot list itself as a group mailbox"
        );
        ensure!(
            !mailboxes[..i].contains(&mb),
            "duplicate mailbox node id in group mailbox list"
        );
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Request {
    /// Join `tag`'s tree (candidate `roots` in order), presenting `cap`.
    /// The group's deliveries go to this application. `mailboxes`: the
    /// group's mailbox list (from its Welcome), the only sources whose
    /// `Stored` acks for it are taken.
    Subscribe {
        tag: GroupTag,
        roots: Vec<NodeId>,
        cap: Option<Capability>,
        mailboxes: Vec<NodeId>,
    },
    /// Drop this node's local subscription to `tag`. A node left with no
    /// branch leaves the tree. Undelivered messages for the group are
    /// discarded.
    Unsubscribe {
        tag: GroupTag,
    },
    /// Use `cap` when publishing to its group.
    GrantPublish {
        cap: Capability,
    },
    /// Publish `payload` (MLS ciphertext) to `tag`. With `idem`, a repeat
    /// of the same request returns the first message id and sends nothing.
    Send {
        tag: GroupTag,
        payload: Vec<u8>,
        idem: Option<[u8; 16]>,
    },
    /// Send `payload` to node `dest`. Unicast exists only for conversation
    /// bootstrap (Knock and Welcome envelopes) and is limited in size and
    /// rate.
    SendTo {
        dest: NodeId,
        payload: Vec<u8>,
        idem: Option<[u8; 16]>,
    },
    /// Issue a capability for this node's own group `nonce` (its tag is
    /// derived from this node's key and `nonce`). Deterministic: the same
    /// request always yields the same capability.
    IssueCap {
        nonce: u32,
        node: NodeId,
        right: Right,
        version: u32,
    },
    /// As the group's admin, revoke `subject`'s `rights` up to `version`.
    Revoke {
        tag: GroupTag,
        /// The group's nonce (its tag is derived from our key and it).
        nonce: u32,
        subject: NodeId,
        rights: Vec<Right>,
        version: u32,
    },
    /// This application's oldest unacknowledged delivery; waits up to
    /// `wait_ms` for one.
    Next {
        wait_ms: u64,
    },
    /// The application has durably handled `src`'s message `msg_id` (one
    /// of its own deliveries).
    Ack {
        src: NodeId,
        msg_id: MsgId,
    },
    /// The node's status. `rows`: also count every table's rows
    /// ([`StorageStats::table_rows`]), which costs a scan per table on the
    /// event loop: for measurements, not for polling.
    Status {
        rows: bool,
    },
    /// Issue a network invitation whose credential carries `flags`
    /// (`mesh_core::cred::MAY_ADD` and/or `mesh_core::cred::MAY_GATEWAY`).
    /// Only the origination node or a network admin may invite, and only
    /// the origination node may set flags.
    Invite {
        flags: u8,
        ttl_s: u32,
        /// An application's offer to embed, opaque to the node (`chat2:…`).
        offer: Option<String>,
    },
    /// Request a single-use standard-node (`flags = 0`) network invitation
    /// (spec/enroll.md §7). Mints locally when this node has its own
    /// enrollment listener and authority, or asks its issuer over
    /// `msg-admin/1`.
    RemoteInvite {
        ttl_s: u32,
        /// An application's offer to embed, opaque to the node (`chat2:…`).
        offer: Option<String>,
    },
    /// Enroll with the issuer named in `token`.
    Enroll {
        token: String,
    },
    /// As the origination node, revoke `node` from the network, and send
    /// the revocation (spec/net.md, Network revocation).
    RevokeNode {
        node: NodeId,
    },
    Peers,
    /// The nearest node offering `service` (spec/app.md §4): this node if
    /// it does, else the announcing origin with the lowest route metric.
    Resolve {
        service: String,
    },
    /// Start uploading the encrypted blob file at `path` to the first reachable
    /// mailbox listed on `tag`'s subscription over `msg-blob/1` (spec/media.md §6).
    BlobPut {
        tag: GroupTag,
        blob_id: [u8; 32],
        path: String,
    },
    /// Start downloading `(tag, blob_id)` into `path`, probing `tag`'s listed
    /// mailboxes in order and resuming on 65,552-byte chunk boundaries (spec/media.md §6).
    BlobGet {
        tag: GroupTag,
        blob_id: [u8; 32],
        path: String,
    },
    /// Progress and outcome of the most recent blob transfer for `(tag, blob_id)`
    /// (spec/media.md §6).
    BlobStatus {
        tag: GroupTag,
        blob_id: [u8; 32],
    },
    /// Abort an in-flight blob transfer for `(tag, blob_id)` (spec/media.md §6).
    BlobCancel {
        tag: GroupTag,
        blob_id: [u8; 32],
    },
    /// Return a consistent point-in-time CBOR snapshot of enrollment,
    /// membership, `next_msg`, and highest radio `boot` counter directly in
    /// memory (spec/app.md §6, spec/backup.md §6).
    ExportNode,
    /// Clear the post-restore delegated-enrollment hold on an origination node
    /// once administrators and network revocations have been reconciled
    /// (spec/backup.md §5, spec/enroll.md §7).
    ResumeDelegatedEnroll,
    /// Replace the mailbox list on an existing subscription for `tag` without
    /// changing its roots or subscribe capability (spec/app.md §4).
    SetMailboxes {
        tag: GroupTag,
        mailboxes: Vec<NodeId>,
    },
    /// Register or update this device's wake-up push endpoint on `peer`
    /// (`None` = this node's issuer) over `msg-push/1`.
    PushRegister {
        peer: Option<NodeId>,
        push_url: String,
        auth_token: SecretString,
        tags: Vec<GroupTag>,
    },
    /// Remove this device's wake-up push endpoint on `peer`
    /// (`None` = this node's issuer) over `msg-push/1`.
    PushUnregister {
        peer: Option<NodeId>,
    },
}

/// Lifecycle state of an in-memory blob transfer (spec/media.md §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobTransferState {
    Running,
    Done,
    Failed,
    Cancelled,
    Unknown,
}

/// Progress and outcome reported by [`Request::BlobStatus`] (spec/media.md §6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobState {
    pub state: BlobTransferState,
    pub bytes_done: u32,
    pub bytes_total: u32,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerInfo {
    pub name: String,
    pub node_id: NodeId,
    pub up: bool,
}

/// Link transport over which a live delivery arrived at this node.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeliveryTransport {
    Quic,
    Lora,
}

/// How an incoming delivery reached this node (spec/app.md §5).
/// Diagnostic/informational only: `hops` and `age_ms` are mutated by relays
/// and not covered by the source signature.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeliveryMeta {
    Live {
        /// Relay hops recorded in the `net` v5 header (`0` = direct from source).
        hops: u8,
        /// Transit holding time from the `net` v5 header, in milliseconds.
        age_ms: u32,
        /// Immediate neighbor that handed the message to this node.
        via: NodeId,
        /// Link transport over which it arrived.
        transport: DeliveryTransport,
        /// Last-hop LoRa RSSI in dBm, if reported by the modem.
        rssi_dbm: Option<i16>,
        /// Last-hop LoRa SNR in quarter-dB (`snr_db = snr_qdb / 4.0`), if reported.
        snr_qdb: Option<i8>,
    },
    Mailbox {
        /// Mailbox node that served the `Batch` containing this message.
        mailbox: NodeId,
    },
}

const META_FORMAT: u8 = 0x01;
const META_LIVE: u8 = 1;
const META_MAILBOX: u8 = 2;
const META_HAS_RSSI: u8 = 0x01;
const META_HAS_SNR: u8 = 0x02;

impl DeliveryMeta {
    /// Immediate authenticated ingress neighbor for a live delivery, if any.
    pub(crate) fn live_via(&self) -> Option<[u8; 16]> {
        match self {
            DeliveryMeta::Live { via, .. } => Some(via.0),
            DeliveryMeta::Mailbox { .. } => None,
        }
    }

    /// Versioned binary encoding for SQLite storage (`inbox.meta`,
    /// `history.meta`, `pending.meta`), independent of serde/postcard.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(28);
        out.push(META_FORMAT);
        match self {
            DeliveryMeta::Live {
                hops,
                age_ms,
                via,
                transport,
                rssi_dbm,
                snr_qdb,
            } => {
                out.push(META_LIVE);
                out.push(*hops);
                out.extend_from_slice(&age_ms.to_be_bytes());
                out.extend_from_slice(&via.0);
                out.push(match transport {
                    DeliveryTransport::Quic => 0,
                    DeliveryTransport::Lora => 1,
                });
                let mut flags = 0u8;
                if rssi_dbm.is_some() {
                    flags |= META_HAS_RSSI;
                }
                if snr_qdb.is_some() {
                    flags |= META_HAS_SNR;
                }
                out.push(flags);
                if let Some(r) = rssi_dbm {
                    out.extend_from_slice(&r.to_be_bytes());
                }
                if let Some(s) = snr_qdb {
                    out.push(*s as u8);
                }
            }
            DeliveryMeta::Mailbox { mailbox } => {
                out.push(META_MAILBOX);
                out.extend_from_slice(&mailbox.0);
            }
        }
        out
    }

    /// Decode a stored [`DeliveryMeta`] blob. Returns `Ok(None)` for unknown
    /// format/tag bytes so newer formats degrade cleanly on older readers.
    pub fn decode(b: &[u8]) -> Result<Option<Self>> {
        if b.len() < 2 {
            bail!("delivery meta too short ({} bytes)", b.len());
        }
        if b[0] != META_FORMAT {
            return Ok(None);
        }
        match b[1] {
            META_LIVE => {
                ensure!(
                    b.len() >= 25,
                    "live delivery meta truncated ({} bytes)",
                    b.len()
                );
                let hops = b[2];
                let age_ms = u32::from_be_bytes(b[3..7].try_into()?);
                let via = NodeId(b[7..23].try_into()?);
                let transport = match b[23] {
                    0 => DeliveryTransport::Quic,
                    1 => DeliveryTransport::Lora,
                    _ => return Ok(None),
                };
                let flags = b[24];
                let mut i = 25;
                let rssi_dbm = if flags & META_HAS_RSSI != 0 {
                    ensure!(b.len() >= i + 2, "live delivery meta missing rssi");
                    let r = i16::from_be_bytes(b[i..i + 2].try_into()?);
                    i += 2;
                    Some(r)
                } else {
                    None
                };
                let snr_qdb = if flags & META_HAS_SNR != 0 {
                    ensure!(b.len() > i, "live delivery meta missing snr");
                    let s = b[i] as i8;
                    i += 1;
                    Some(s)
                } else {
                    None
                };
                ensure!(i == b.len(), "trailing bytes in live delivery meta");
                Ok(Some(DeliveryMeta::Live {
                    hops,
                    age_ms,
                    via,
                    transport,
                    rssi_dbm,
                    snr_qdb,
                }))
            }
            META_MAILBOX => {
                ensure!(
                    b.len() == 18,
                    "mailbox delivery meta wrong length ({})",
                    b.len()
                );
                let mailbox = NodeId(b[2..18].try_into()?);
                Ok(Some(DeliveryMeta::Mailbox { mailbox }))
            }
            _ => Ok(None),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppDelivery {
    pub msg_id: MsgId,
    pub src: NodeId,
    /// The group it was published to; `None`: sent to this node by
    /// unicast (which no capability gates).
    pub group: Option<GroupTag>,
    pub payload: Vec<u8>,
    /// How this delivery arrived at the node (live hop metadata or mailbox).
    pub meta: Option<DeliveryMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    pub node_id: NodeId,
    /// The links with a live connection.
    pub links_up: Vec<LinkUp>,
    pub pending_outbox: usize,
    /// Accepted outbox entries (kept for dedup) and acknowledged inbox
    /// rows still stored.
    pub done_rows: (u64, u64),
    /// Message keys in the dedup set.
    pub seen: usize,
    pub trees: usize,
    pub metrics: Metrics,
    pub hops: HopStats,
    /// Pending outbox rows per "peer/kind".
    pub pending_by_kind: BTreeMap<String, usize>,
    pub storage: StorageStats,
    pub readiness: Readiness,
    /// Deliveries the node dropped instead of putting in an inbox, by
    /// reason (spec/app.md §3).
    pub dropped: BTreeMap<String, u64>,
    /// The nodes this node holds network revocation records for.
    pub net_revoked: Vec<NodeId>,
    /// The node that issued this node's credential (its upstream since
    /// enrollment), or none for an origination node or one not enrolled.
    pub issuer: Option<NodeId>,
    /// Whether this node has authority to invite standard nodes
    /// (origination node or `MAY_ADD` network admin, spec/enroll.md §1).
    pub can_invite: bool,
    /// This node's routes (spec/net.md, Routing): (destination, next hop),
    /// by destination.
    pub routes: Vec<(NodeId, NodeId)>,
    /// Each LoRa interface's state and counters, by interface name, off
    /// or not.
    pub radio: BTreeMap<String, RadioStats>,
    /// The radio media this node holds, by name, with their parameters
    /// (spec/enroll.md §4, Radio media; not their keys).
    pub media: Vec<(String, crate::invite::RadioParams)>,
    /// Whether remote delegated enrollment (`msg-admin/1`) is paused on this
    /// restored origination node pending operator reconciliation.
    #[serde(default)]
    pub delegated_enroll_paused: bool,
}

impl Status {
    /// Whether the link named `name` is up.
    pub fn is_up(&self, name: &str) -> bool {
        self.links_up.iter().any(|l| l.name == name)
    }
}

/// A link that is up: its name (a peer's) and the interface it is on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkUp {
    pub name: String,
    pub iface: String,
}

/// A LoRa interface's state, and its counters since it last started
/// (radio-link's `Stats`, the part worth showing).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RadioStats {
    /// Its boot epoch while it is started; `None` while it is stopped,
    /// its device missing or lost (spec/link.md, Stopping and starting an
    /// interface).
    pub boot: Option<u16>,
    /// Its active 2-byte radio address on the medium (explicitly configured or
    /// ephemeral random chosen on fresh start).
    #[serde(default)]
    pub addr: Option<u16>,
    /// The neighbors it has a binding up for.
    pub neighbors: Vec<NodeId>,
    /// Each other node heard using this interface's own address on its
    /// medium, and how many of its LinkHellos were (spec/link.md, Address
    /// collisions).
    pub collisions: Vec<(NodeId, u64)>,
    /// Why its last try to open its device failed (the RNode didn't
    /// answer, or refused the configuration), since it last started.
    pub last_error: Option<String>,
    /// Frames handed to the radio, their bytes (tags included) and their
    /// modelled airtime (µs).
    pub tx_frames: u64,
    pub tx_bytes: u64,
    pub tx_air_us: u64,
    /// Of `tx_frames`: LinkHello frames, and Announce broadcast frames.
    pub tx_hellos: u64,
    pub tx_announces: u64,
    /// Queued Announce broadcasts replaced, unsent, by a later one.
    pub announces_superseded: u64,
    /// Frames received that verified and decoded.
    pub rx_frames: u64,
    /// Receivers given up on.
    pub gave_up: u64,
}

impl From<radio_link::Stats> for RadioStats {
    fn from(s: radio_link::Stats) -> Self {
        Self {
            boot: None,
            addr: None,
            neighbors: Vec::new(),
            collisions: Vec::new(),
            last_error: None,
            tx_frames: s.tx_frames,
            tx_bytes: s.tx_bytes,
            tx_air_us: s.tx_air,
            tx_hellos: s.tx_hellos,
            tx_announces: s.tx_announces,
            announces_superseded: s.announces_superseded,
            rx_frames: s.rx_frames,
            gave_up: s.gave_up,
        }
    }
}

/// What the node database costs, since the daemon started.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StorageStats {
    /// Logical writes SQLite issued, per file kind, and checkpoints.
    pub io: crate::iostat::IoStats,
    pub commits: crate::store::Commits,
    /// Current size of the database file and its WAL.
    pub db_bytes: u64,
    pub wal_bytes: u64,
    /// The core's steps in memory (committed, rolled back).
    pub rows: crate::persist::RowStats,
    /// What the batches of steps wrote, and how long steps waited to be
    /// durable (`daemon::sink`).
    pub batches: crate::store::BatchStats,
    /// The event loop's side of the pipeline.
    pub pipeline: Pipeline,
    /// Rows written (inserted, updated or deleted) per table, by every
    /// committed step since start.
    pub written: BTreeMap<String, u64>,
    /// Rows per table now, if asked for (`Request::Status { rows: true }`).
    pub table_rows: Option<BTreeMap<String, u64>>,
}

/// The event loop's side of the commit pipeline (`daemon::sink`), since
/// the daemon started. Histograms count per upper bound in ms
/// (`store::COMMIT_BUCKETS_MS`), the last bucket everything slower.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Pipeline {
    /// The most steps, and estimated bytes, ever applied in memory and not
    /// yet durable at once.
    pub pending_max_steps: u64,
    pub pending_max_bytes: u64,
    /// Inputs (hop requests, application requests) set aside while too
    /// much was pending, until the store caught up.
    pub deferred: u64,
    /// Messages and sends refused for low storage (`BUSY StorageLow`).
    pub storage_low: u64,
    /// How late the loop woke for its next deadline (a timer, the sweep, a
    /// try or an expiry due): how long the loop was busy.
    pub loop_lag: Vec<u64>,
    pub loop_lag_max_micros: u64,
    /// How late a probe thread's sleeps woke (`timer_probe`, off by
    /// default): what a clocked radio task would see.
    pub timer_lateness: Vec<u64>,
    pub timer_lateness_max_micros: u64,
}

/// How the daemon came up. Times are ms since it started.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Readiness {
    /// Unix ms when the daemon started.
    pub started_ms: u64,
    /// First authenticated link.
    pub first_link_ms: Option<u64>,
    /// First time routing was usable: at least one link up, and every
    /// tree's upstream (where it has one) up.
    pub routing_ms: Option<u64>,
    pub peers: BTreeMap<String, PeerReadiness>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct PeerReadiness {
    /// Connection attempts this node made (it dials only the peers it's
    /// configured to dial).
    pub dial_attempts: u64,
    /// Authenticated connections established, either direction.
    pub connects: u64,
    pub last_up_ms: Option<u64>,
}

/// Hop-protocol counters since the daemon started.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HopStats {
    /// Decisions this node answered, by name ("accepted", "duplicate", or
    /// a refusal or deferral name such as "unauthorized", "not_on_tree").
    pub answered: BTreeMap<String, u64>,
    /// Replies this node received for its own transfers, by the same names
    /// ("no_reply" when none came; "unknown_*" for codes it doesn't know).
    pub received: BTreeMap<String, u64>,
    /// Transfer attempts started, by message kind, plus "class:<class>"
    /// (recovery covers replays and rejoins) and "link:<peer name>/<kind>"
    /// (which link carried them); and "linkhello", the LinkHellos this node
    /// made for its radio interfaces to broadcast.
    pub attempts: BTreeMap<String, u64>,
    /// Replies with a code this build doesn't know (kept, retried).
    pub incompatible_replies: u64,
    /// Pending rows retired as redundant (coalesced joins, superseded
    /// revocations).
    pub superseded: u64,
    /// Pending data rows dropped because their branch left the tree.
    pub branch_closed_rows: u64,
    /// Joins/prunes refused admission over the per-peer control cap (the
    /// core retries them).
    pub control_refused: u64,
    /// Messages this node took (committed, including duplicates) and their
    /// wire bytes: the denominator for storage cost per message.
    pub taken: u64,
    pub taken_bytes: u64,
}

/// What a send produced.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sent {
    pub msg_id: MsgId,
    /// Seconds until the message expires, plus the node's expiry slack:
    /// when an application waiting for an ack retries (spec/app.md §4).
    pub expires_s: u32,
}

/// Sensitive byte payload carried over the local application IPC socket
/// (for example `Response::NodeSnapshot`), zeroized on drop and redacted in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn into_zeroizing(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(std::mem::take(&mut self.0))
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[REDACTED; {} bytes]", self.0.len())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Sensitive UTF-8 secret carried over the local application IPC socket
/// (for example `Request::PushRegister::auth_token`), zeroized on drop and
/// redacted in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: String) -> Self {
        Self(s)
    }

    pub fn into_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[REDACTED; {} bytes]", self.0.len())
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Response {
    Ok,
    Sent(Sent),
    Cap(Capability),
    Token(String),
    Peers(Vec<PeerInfo>),
    Delivery(Option<AppDelivery>),
    Status(Box<Status>),
    Err(String),
    Resolved(Option<NodeId>),
    BlobState(BlobState),
    NodeSnapshot(SecretBytes),
}

/// Default blocking read timeout for external `app.sock` connections.
const SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(120);

fn encode_frame(v: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
    let b = Zeroizing::new(postcard::to_stdvec(v)?);
    ensure!(b.len() <= MAX_FRAME, "frame too large");
    Ok(b)
}

fn write_encoded_frame(w: &mut impl std::io::Write, b: &[u8]) -> Result<()> {
    w.write_all(&(b.len() as u32).to_be_bytes())?;
    w.write_all(b)?;
    w.flush()?;
    Ok(())
}

pub fn write_frame(w: &mut impl std::io::Write, v: &impl Serialize) -> Result<()> {
    let b = encode_frame(v)?;
    write_encoded_frame(w, &b)
}

pub fn read_frame<T: for<'de> Deserialize<'de>>(r: &mut impl std::io::Read) -> Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    ensure!(n <= MAX_FRAME, "frame too large");
    let mut b = Zeroizing::new(vec![0u8; n]);
    r.read_exact(&mut b)?;
    Ok(postcard::from_bytes(&b)?)
}

/// Blocking client for the local application API, as one application.
pub struct Client {
    stream: Option<UnixStream>,
}

impl Client {
    /// Connect as application `app` (the first frame names it).
    pub fn connect(path: &Path, app: &str) -> Result<Self> {
        check_app_name(app)?;
        let stream =
            UnixStream::connect(path).with_context(|| format!("connecting {}", path.display()))?;
        stream.set_read_timeout(Some(SOCKET_READ_TIMEOUT))?;
        Self::from_stream(stream, app)
    }

    /// Name application `app` on an already connected stream, such as one
    /// end of an in-process socket pair (spec/app.md §7). Preserves the
    /// stream's existing timeouts; callers that want a read timeout can set
    /// one on `stream` or via [`Client::set_read_timeout`].
    pub fn from_stream(mut stream: UnixStream, app: &str) -> Result<Self> {
        check_app_name(app)?;
        write_frame(&mut stream, &app)?;
        Ok(Self {
            stream: Some(stream),
        })
    }

    /// Override the blocking read timeout for subsequent IPC calls on this client.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        let stream = self
            .stream
            .as_ref()
            .ok_or_else(|| anyhow!("app client connection closed"))?;
        stream.set_read_timeout(timeout)?;
        Ok(())
    }

    /// Whether this client's stream has been closed after a transport or
    /// framing error.
    pub fn is_closed(&self) -> bool {
        self.stream.is_none()
    }

    /// Wait until the socket accepts connections.
    pub fn wait(path: &Path, app: &str, timeout: Duration) -> Result<Self> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match Self::connect(path, app) {
                Ok(c) => return Ok(c),
                Err(e) if std::time::Instant::now() >= deadline => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }

    pub fn call(&mut self, req: &Request) -> Result<Response> {
        ensure!(self.stream.is_some(), "app client connection closed");
        // Serialize and size-check before touching the stream so a local
        // encoding or size error never perturbs request/response framing.
        let frame = encode_frame(req)?;
        let r: Response = {
            let stream = self.stream.as_mut().expect("checked above");
            match write_encoded_frame(stream, &frame).and_then(|()| read_frame(stream)) {
                Ok(r) => r,
                Err(e) => {
                    // Any I/O or framing error (such as a read timeout) leaves
                    // request/response framing ambiguous; close the stream so a
                    // delayed reply can never be misread by a subsequent call.
                    if let Some(s) = self.stream.take() {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                    return Err(e);
                }
            }
        };
        if let Response::Err(e) = &r {
            // The app protocol carries the core refusal as text. A daemon
            // that rolled back its step prefixes the cause with this context.
            if matches!(req, Request::Revoke { .. })
                && e.strip_prefix("step rolled back: ").unwrap_or(e)
                    == mesh_core::node::RevocationLimit.to_string()
            {
                return Err(mesh_core::node::RevocationLimit.into());
            }
            bail!("node: {e}");
        }
        Ok(r)
    }

    pub fn subscribe(
        &mut self,
        tag: GroupTag,
        roots: Vec<NodeId>,
        cap: Option<Capability>,
        mailboxes: Vec<NodeId>,
    ) -> Result<()> {
        self.call(&Request::Subscribe {
            tag,
            roots,
            cap,
            mailboxes,
        })
        .map(|_| ())
    }

    pub fn unsubscribe(&mut self, tag: GroupTag) -> Result<()> {
        self.call(&Request::Unsubscribe { tag }).map(|_| ())
    }

    pub fn set_mailboxes(&mut self, tag: GroupTag, mailboxes: Vec<NodeId>) -> Result<()> {
        self.call(&Request::SetMailboxes { tag, mailboxes })
            .map(|_| ())
    }

    pub fn grant_publish(&mut self, cap: Capability) -> Result<()> {
        self.call(&Request::GrantPublish { cap }).map(|_| ())
    }

    pub fn send(&mut self, tag: GroupTag, payload: Vec<u8>) -> Result<Sent> {
        self.send_idem(tag, payload, None)
    }

    pub fn send_idem(
        &mut self,
        tag: GroupTag,
        payload: Vec<u8>,
        idem: Option<[u8; 16]>,
    ) -> Result<Sent> {
        match self.call(&Request::Send { tag, payload, idem })? {
            Response::Sent(s) => Ok(s),
            r => bail!("unexpected {r:?}"),
        }
    }

    pub fn send_to(
        &mut self,
        dest: NodeId,
        payload: Vec<u8>,
        idem: Option<[u8; 16]>,
    ) -> Result<Sent> {
        match self.call(&Request::SendTo {
            dest,
            payload,
            idem,
        })? {
            Response::Sent(s) => Ok(s),
            r => bail!("unexpected {r:?}"),
        }
    }

    pub fn issue_cap(
        &mut self,
        nonce: u32,
        node: NodeId,
        right: Right,
        version: u32,
    ) -> Result<Capability> {
        match self.call(&Request::IssueCap {
            nonce,
            node,
            right,
            version,
        })? {
            Response::Cap(c) => Ok(c),
            r => bail!("unexpected {r:?}"),
        }
    }

    /// Revoke in a group with nonce 1 (as test groups use).
    pub fn revoke(
        &mut self,
        tag: GroupTag,
        subject: NodeId,
        rights: Vec<Right>,
        version: u32,
    ) -> Result<()> {
        self.revoke_in(tag, 1, subject, rights, version)
    }

    pub fn revoke_in(
        &mut self,
        tag: GroupTag,
        nonce: u32,
        subject: NodeId,
        rights: Vec<Right>,
        version: u32,
    ) -> Result<()> {
        self.call(&Request::Revoke {
            tag,
            nonce,
            subject,
            rights,
            version,
        })
        .map(|_| ())
    }

    pub fn next(&mut self, wait: Duration) -> Result<Option<AppDelivery>> {
        match self.call(&Request::Next {
            wait_ms: wait.as_millis() as u64,
        })? {
            Response::Delivery(d) => Ok(d),
            r => bail!("unexpected {r:?}"),
        }
    }

    pub fn ack(&mut self, src: NodeId, msg_id: MsgId) -> Result<()> {
        self.call(&Request::Ack { src, msg_id }).map(|_| ())
    }

    pub fn invite(&mut self, flags: u8, ttl_s: u32, offer: Option<String>) -> Result<String> {
        match self.call(&Request::Invite {
            flags,
            ttl_s,
            offer,
        })? {
            Response::Token(t) => Ok(t),
            r => bail!("unexpected {r:?}"),
        }
    }

    pub fn remote_invite(&mut self, ttl_s: u32, offer: Option<String>) -> Result<String> {
        match self.call(&Request::RemoteInvite { ttl_s, offer })? {
            Response::Token(t) => Ok(t),
            r => bail!("unexpected {r:?}"),
        }
    }

    pub fn enroll(&mut self, token: &str) -> Result<()> {
        self.call(&Request::Enroll {
            token: token.to_owned(),
        })
        .map(|_| ())
    }

    /// Revoke `node` from the network ([`Request::RevokeNode`]).
    pub fn revoke_node(&mut self, node: NodeId) -> Result<()> {
        self.call(&Request::RevokeNode { node }).map(|_| ())
    }

    /// The nearest node offering `service` ([`Request::Resolve`]).
    pub fn resolve(&mut self, service: &str) -> Result<Option<NodeId>> {
        match self.call(&Request::Resolve {
            service: service.to_owned(),
        })? {
            Response::Resolved(n) => Ok(n),
            r => bail!("unexpected {r:?}"),
        }
    }

    /// Start uploading the encrypted blob at `path` for `tag` ([`Request::BlobPut`]).
    pub fn blob_put(&mut self, tag: GroupTag, blob_id: [u8; 32], path: &Path) -> Result<()> {
        let path = path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("blob path is not valid UTF-8"))?
            .to_owned();
        self.call(&Request::BlobPut { tag, blob_id, path })
            .map(|_| ())
    }

    /// Start downloading `(tag, blob_id)` into `path` ([`Request::BlobGet`]).
    pub fn blob_get(&mut self, tag: GroupTag, blob_id: [u8; 32], path: &Path) -> Result<()> {
        let path = path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("blob path is not valid UTF-8"))?
            .to_owned();
        self.call(&Request::BlobGet { tag, blob_id, path })
            .map(|_| ())
    }

    /// Query progress and outcome for `(tag, blob_id)` ([`Request::BlobStatus`]).
    pub fn blob_status(&mut self, tag: GroupTag, blob_id: [u8; 32]) -> Result<BlobState> {
        match self.call(&Request::BlobStatus { tag, blob_id })? {
            Response::BlobState(s) => Ok(s),
            r => bail!("unexpected {r:?}"),
        }
    }

    /// Abort an in-flight transfer for `(tag, blob_id)` ([`Request::BlobCancel`]).
    pub fn blob_cancel(&mut self, tag: GroupTag, blob_id: [u8; 32]) -> Result<()> {
        self.call(&Request::BlobCancel { tag, blob_id }).map(|_| ())
    }

    /// Return a consistent CBOR node snapshot for backup ([`Request::ExportNode`]).
    pub fn export_node(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        match self.call(&Request::ExportNode)? {
            Response::NodeSnapshot(bytes) => Ok(bytes.into_zeroizing()),
            r => bail!("unexpected {r:?}"),
        }
    }

    /// Clear the post-restore delegated-enrollment hold on an origination node
    /// ([`Request::ResumeDelegatedEnroll`]).
    pub fn resume_delegated_enroll(&mut self) -> Result<()> {
        self.call(&Request::ResumeDelegatedEnroll).map(|_| ())
    }

    /// Register or update this device's wake-up push endpoint on `peer`
    /// (`None` = this node's issuer) over `msg-push/1`.
    pub fn push_register(
        &mut self,
        peer: Option<NodeId>,
        push_url: String,
        auth_token: String,
        tags: Vec<GroupTag>,
    ) -> Result<()> {
        self.call(&Request::PushRegister {
            peer,
            push_url,
            auth_token: SecretString::new(auth_token),
            tags,
        })
        .map(|_| ())
    }

    /// Remove this device's wake-up push endpoint on `peer`
    /// (`None` = this node's issuer) over `msg-push/1`.
    pub fn push_unregister(&mut self, peer: Option<NodeId>) -> Result<()> {
        self.call(&Request::PushUnregister { peer }).map(|_| ())
    }

    pub fn peers(&mut self) -> Result<Vec<PeerInfo>> {
        match self.call(&Request::Peers)? {
            Response::Peers(p) => Ok(p),
            r => bail!("unexpected {r:?}"),
        }
    }

    pub fn status(&mut self) -> Result<Status> {
        self.status_of(false)
    }

    /// [`Client::status`] with every table's row count (a scan per table
    /// in the daemon).
    pub fn status_with_rows(&mut self) -> Result<Status> {
        self.status_of(true)
    }

    fn status_of(&mut self, rows: bool) -> Result<Status> {
        match self.call(&Request::Status { rows })? {
            Response::Status(s) => Ok(*s),
            r => bail!("unexpected {r:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_meta_round_trips_and_ignores_unknown_versions() {
        let cases = [
            DeliveryMeta::Live {
                hops: 0,
                age_ms: 0,
                via: NodeId([0x11; 16]),
                transport: DeliveryTransport::Quic,
                rssi_dbm: None,
                snr_qdb: None,
            },
            DeliveryMeta::Live {
                hops: 3,
                age_ms: 12_345,
                via: NodeId([0x22; 16]),
                transport: DeliveryTransport::Lora,
                rssi_dbm: Some(-98),
                snr_qdb: Some(30),
            },
            DeliveryMeta::Live {
                hops: 1,
                age_ms: 500,
                via: NodeId([0x33; 16]),
                transport: DeliveryTransport::Lora,
                rssi_dbm: Some(-115),
                snr_qdb: None,
            },
            DeliveryMeta::Mailbox {
                mailbox: NodeId([0x44; 16]),
            },
        ];
        for c in cases {
            let enc = c.encode();
            assert_eq!(DeliveryMeta::decode(&enc).unwrap(), Some(c));
        }
        // Unknown format or tag degrades cleanly to None.
        assert_eq!(DeliveryMeta::decode(&[0x02, 0x01, 0x00]).unwrap(), None);
        assert_eq!(DeliveryMeta::decode(&[0x01, 0x99]).unwrap(), None);
        // Truncated blobs fail cleanly.
        assert!(DeliveryMeta::decode(&[0x01]).is_err());
        assert!(DeliveryMeta::decode(&[0x01, 0x02, 0x00]).is_err());
    }

    #[test]
    fn from_stream_leaves_read_timeout_unset_while_connect_sets_default() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let client = Client::from_stream(ours, "chat").unwrap();
        assert_eq!(
            client.stream.as_ref().unwrap().read_timeout().unwrap(),
            None
        );
        assert_eq!(read_frame::<String>(&mut theirs).unwrap(), "chat");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            assert_eq!(read_frame::<String>(&mut s).unwrap(), "cli");
        });
        let ext = Client::connect(&path, "cli").unwrap();
        assert_eq!(
            ext.stream.as_ref().unwrap().read_timeout().unwrap(),
            Some(SOCKET_READ_TIMEOUT)
        );
        srv.join().unwrap();
    }

    #[test]
    fn call_closes_stream_on_read_timeout_preventing_desync() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let (timed_out_tx, timed_out_rx) = std::sync::mpsc::channel();
        let srv = std::thread::spawn(move || {
            assert_eq!(read_frame::<String>(&mut theirs).unwrap(), "chat");
            let req: Request = read_frame(&mut theirs).unwrap();
            assert!(matches!(req, Request::Peers));
            // Simulate a delayed reply arriving after the client's read timed out
            // (e.g., XNU SO_RCVTIMEO expiring while an iOS app was suspended).
            timed_out_rx.recv().unwrap();
            let delayed = Response::Peers(vec![PeerInfo {
                name: "tycus-gw".into(),
                node_id: NodeId([0xc5; 16]),
                up: false,
            }]);
            // Either the delayed write fails with BrokenPipe/ECONNRESET or the
            // next read sees EOF because the client shut down its end.
            if write_frame(&mut theirs, &delayed).is_ok() {
                assert!(read_frame::<Request>(&mut theirs).is_err());
            }
        });

        let mut client = Client::from_stream(ours, "chat").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let err = client.peers().unwrap_err();
        let io_err = err
            .downcast_ref::<std::io::Error>()
            .expect("timeout surfaces as io::Error");
        assert!(
            matches!(
                io_err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "unexpected error kind: {io_err:?}"
        );
        assert!(client.is_closed());
        timed_out_tx.send(()).unwrap();
        srv.join().unwrap();

        // A subsequent call must fail closed rather than reading the stale
        // `Response::Peers` frame.
        let next_err = client.status().unwrap_err();
        assert!(
            next_err.to_string().contains("closed"),
            "expected closed error, got: {next_err:#}"
        );
        assert!(client.set_read_timeout(None).is_err());
    }

    #[test]
    fn call_keeps_stream_open_on_response_err_and_oversized_request() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let srv = std::thread::spawn(move || {
            assert_eq!(read_frame::<String>(&mut theirs).unwrap(), "chat");
            let r1: Request = read_frame(&mut theirs).unwrap();
            assert!(matches!(r1, Request::Peers));
            write_frame(&mut theirs, &Response::Err("temporary failure".into())).unwrap();

            let r2: Request = read_frame(&mut theirs).unwrap();
            assert!(matches!(r2, Request::Peers));
            write_frame(
                &mut theirs,
                &Response::Peers(vec![PeerInfo {
                    name: "tycus-gw".into(),
                    node_id: NodeId([0xaa; 16]),
                    up: true,
                }]),
            )
            .unwrap();
        });

        let mut client = Client::from_stream(ours, "chat").unwrap();
        let err = client.peers().unwrap_err();
        assert!(err.to_string().contains("temporary failure"), "{err:#}");
        assert!(!client.is_closed());

        // Oversized request fails locally before touching the socket.
        let big = client
            .send(GroupTag([0; 16]), vec![0u8; MAX_FRAME + 1])
            .unwrap_err();
        assert!(big.to_string().contains("frame too large"), "{big:#}");
        assert!(!client.is_closed());

        // Stream remains synchronized for subsequent calls.
        let peers = client.peers().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].name, "tycus-gw");
        assert!(peers[0].up);
        srv.join().unwrap();
    }
}
