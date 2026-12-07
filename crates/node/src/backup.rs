//! Encrypted identity backup and restore (spec/backup.md).
//!
//! One unified `.tycus` file format protected by Argon2id + 64 KiB chunked
//! ChaCha20-Poly1305 STREAM with the 36-byte header authenticated as AAD.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use bzip2::Compression;
use bzip2::read::BzDecoder;
use bzip2::write::BzEncoder;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use identity::NodeKey;
use mesh_core::cred::{self, Credential};
use mesh_core::msg::{Capability, NetRevocation, Revocation, Right};
use mesh_core::{GroupTag, Host, NodeId};
use mesh_link::{InterfaceId, LinkId, PeerId};
use rand::RngCore as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::config::{CONFIG_VERSION, NodeConfig, check_medium_name};
use crate::crypto::Ed25519;
use crate::daemon::Paths;
use crate::invite::{Medium, RADIO_LEN, RadioParams};
use crate::store::{
    BACKUP_BOOT_FLOOR, MembershipSnapshot, PeerRow, RESET_NEXT_MSG, RevokedSnapshot, Store, SubApp,
    SubSnapshot,
};

/// 8-byte ASCII magic prefix (`TYCUSBAK`, spec/backup.md §3).
pub const MAGIC: &[u8; 8] = b"TYCUSBAK";
/// Backup file format version (spec/backup.md §3).
pub const FORMAT_VERSION: u8 = 0x01;
/// KDF identifier: Argon2id v0x13 (spec/backup.md §3).
pub const KDF_ARGON2ID: u8 = 0x01;
/// Compression codes (spec/backup.md §3).
pub const COMPRESS_NONE: u8 = 0x00;
pub const COMPRESS_BZIP2: u8 = 0x01;
/// Fixed header length in bytes (spec/backup.md §3).
pub const HEADER_LEN: usize = 36;
/// 64 KiB STREAM plaintext chunk size (spec/backup.md §3).
pub const CHUNK_PLAIN_LEN: usize = 65_536;
/// Poly1305 authentication tag length.
pub const AEAD_TAG_LEN: usize = 16;
/// Non-final STREAM ciphertext chunk size.
pub const CHUNK_CIPHER_LEN: usize = CHUNK_PLAIN_LEN + AEAD_TAG_LEN;
/// Minimum valid ciphertext (1 byte plaintext + 16 byte tag).
pub const MIN_CIPHER_LEN: usize = 1 + AEAD_TAG_LEN;
/// Hard ceiling on encrypted `.tycus` file size (128 MiB, spec/backup.md §3).
pub const MAX_ENCRYPTED_BYTES: u64 = 128 << 20;
/// Hard ceiling on decompressed CBOR payload (256 MiB, spec/backup.md §3).
pub const MAX_DECOMPRESSED_BYTES: usize = 256 << 20;
/// Maximum network revocations allowed in a backup (matching `mesh_core`).
const MAX_BACKUP_NET_REVOCATIONS: usize = 256;
/// Most distinct peers a backup may restore, and most of them it may have
/// this node dial. Far above what a node holds; they bound what a crafted
/// archive can make the restored node store and connect to.
const MAX_BACKUP_PEERS: usize = 4096;
const MAX_BACKUP_DIAL_PEERS: usize = 64;
/// Maximum safe exported `next_msg` so `next_msg + NEXT_MSG_JUMP` leaves
/// headroom below SQLite's `i64::MAX` for future messages.
const MAX_SAFE_NEXT_MSG: u64 = (i64::MAX as u64) - NEXT_MSG_JUMP - 1_000_000_000;

/// Default Argon2id parameters for mobile and desktop (spec/backup.md §2).
pub const DEFAULT_M_COST_KIB: u32 = 65_536;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u8 = 1;

/// Constrained-device Argon2id memory parameter (16 MiB, spec/backup.md §2).
pub const LOW_MEM_M_COST_KIB: u32 = 16_384;

/// Allowed Argon2id parameter bounds on import (spec/backup.md §2).
pub const MIN_M_COST_KIB: u32 = 16_384;
pub const MAX_M_COST_KIB: u32 = 262_144;
pub const MIN_T_COST: u32 = 2;
pub const MAX_T_COST: u32 = 16;
pub const MIN_P_COST: u8 = 1;
pub const MAX_P_COST: u8 = 4;

/// Stride added to `exported.next_msg` on import (spec/backup.md §5).
pub const NEXT_MSG_JUMP: u64 = 1_000_000;
/// Stride added to `max_boot` on import (spec/backup.md §5).
pub const BOOT_JUMP: u16 = 4096;

/// Argon2id parameters stored in the backup file header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u8,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }
}

impl KdfParams {
    /// Constrained-device profile (16 MiB, 3 iterations, 1 lane).
    pub fn low_mem() -> Self {
        Self {
            m_cost_kib: LOW_MEM_M_COST_KIB,
            ..Self::default()
        }
    }

    /// Enforce spec/backup.md §2 parameter bounds.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost_kib),
            "Argon2id m_cost {} KiB outside {MIN_M_COST_KIB}..={MAX_M_COST_KIB}",
            self.m_cost_kib
        );
        ensure!(
            (MIN_T_COST..=MAX_T_COST).contains(&self.t_cost),
            "Argon2id t_cost {} outside {MIN_T_COST}..={MAX_T_COST}",
            self.t_cost
        );
        ensure!(
            (MIN_P_COST..=MAX_P_COST).contains(&self.p_cost),
            "Argon2id p_cost {} outside {MIN_P_COST}..={MAX_P_COST}",
            self.p_cost
        );
        Ok(())
    }
}

/// Generate a uniformly random 30-digit decimal recovery code formatted as six
/// hyphen-separated 5-digit groups (`12345-67890-…`, ~99.66 bits of entropy,
/// spec/backup.md §2).
pub fn generate_recovery_code() -> String {
    let mut rng = rand::rng();
    let mut digits = Zeroizing::new([0u8; 30]);
    for d in digits.iter_mut() {
        // Rejection sampling from 0..250 eliminates modulo bias across 0..10.
        loop {
            let mut b = [0u8; 1];
            rng.fill_bytes(&mut b);
            if b[0] < 250 {
                *d = b'0' + (b[0] % 10);
                break;
            }
        }
    }
    let mut out = String::with_capacity(35);
    for (i, &d) in digits.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        out.push(char::from(d));
    }
    out
}

/// Normalize a recovery passphrase for Argon2id (spec/backup.md §2):
/// if `raw` consists solely of ASCII digits, `-`, and ASCII whitespace whose
/// digits total exactly 30, return those 30 ASCII digit bytes; otherwise pass
/// `raw` UTF-8 bytes verbatim.
pub fn normalize_passphrase(raw: &str) -> Vec<u8> {
    if raw
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'-' || b.is_ascii_whitespace())
    {
        let digits: Vec<u8> = raw.bytes().filter(u8::is_ascii_digit).collect();
        if digits.len() == 30 {
            return digits;
        }
    }
    raw.as_bytes().to_vec()
}

fn derive_key(passphrase: &str, salt: &[u8; 16], kdf: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    kdf.validate()?;
    let pw = Zeroizing::new(normalize_passphrase(passphrase));
    ensure!(!pw.is_empty(), "backup passphrase must not be empty");
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, u32::from(kdf.p_cost), Some(32))
        .map_err(|e| anyhow!("invalid Argon2id parameters: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(&pw, salt, key.as_mut())
        .map_err(|e| anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

fn encode_header(kdf: KdfParams, compression: u8, salt: &[u8; 16]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..8].copy_from_slice(MAGIC);
    h[8] = FORMAT_VERSION;
    h[9] = KDF_ARGON2ID;
    h[10..14].copy_from_slice(&kdf.m_cost_kib.to_be_bytes());
    h[14..18].copy_from_slice(&kdf.t_cost.to_be_bytes());
    h[18] = kdf.p_cost;
    h[19] = compression;
    h[20..36].copy_from_slice(salt);
    h
}

fn decode_header(h: &[u8; HEADER_LEN]) -> Result<(KdfParams, u8, [u8; 16])> {
    ensure!(&h[0..8] == MAGIC, "not a Tycus backup file (bad magic)");
    ensure!(
        h[8] == FORMAT_VERSION,
        "unsupported backup version {}",
        h[8]
    );
    ensure!(h[9] == KDF_ARGON2ID, "unsupported backup KDF {}", h[9]);
    let kdf = KdfParams {
        m_cost_kib: u32::from_be_bytes(h[10..14].try_into().expect("4 bytes")),
        t_cost: u32::from_be_bytes(h[14..18].try_into().expect("4 bytes")),
        p_cost: h[18],
    };
    kdf.validate()?;
    let compression = h[19];
    ensure!(
        compression == COMPRESS_NONE || compression == COMPRESS_BZIP2,
        "unsupported backup compression {}",
        compression
    );
    let salt: [u8; 16] = h[20..36].try_into().expect("16 bytes");
    Ok((kdf, compression, salt))
}

fn chunk_nonce(chunk_index: u64, is_final: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&chunk_index.to_be_bytes());
    n[8] = u8::from(is_final);
    n
}

fn read_chunk(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

// ---- CBOR payload (spec/backup.md §4) ----------------------------------

#[derive(Clone, Debug, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct NetworkBackup {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub origination: [u8; 32],
    #[cbor(n(1), with = "minicbor::bytes")]
    pub chain: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct PeerBackup {
    #[n(0)]
    pub iface: String,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub node_id: [u8; 16],
    #[n(2)]
    pub name: String,
    #[n(3)]
    pub addr: Option<String>,
    #[n(4)]
    pub dial: bool,
    #[n(5)]
    pub inviter: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct MediumBackup {
    #[n(0)]
    pub name: String,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub key: [u8; 32],
    #[cbor(n(2), with = "minicbor::bytes")]
    pub radio: [u8; RADIO_LEN],
}

impl Drop for MediumBackup {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct SubBackup {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub tag: [u8; 16],
    #[cbor(n(1), with = "minicbor::bytes")]
    pub roots: Vec<u8>,
    #[cbor(n(2), with = "opt_bytes")]
    pub cap: Option<Vec<u8>>,
    #[n(3)]
    pub app: String,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub mailboxes: Vec<u8>,
    #[cbor(n(5), with = "opt_bytes")]
    pub cursor: Option<Vec<u8>>,
    #[cbor(n(6), with = "opt_bytes16")]
    pub pulled_from: Option<[u8; 16]>,
}

#[derive(Clone, Debug, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct PublishBackup {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub tag: [u8; 16],
    #[cbor(n(1), with = "minicbor::bytes")]
    pub cap: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct RevokedBackup {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub tag: [u8; 16],
    #[cbor(n(1), with = "minicbor::bytes")]
    pub subject: [u8; 16],
    #[n(2)]
    pub right: u8,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub rev: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct MembershipBackup {
    #[n(0)]
    pub subs: Vec<SubBackup>,
    #[n(1)]
    pub publish: Vec<PublishBackup>,
    #[n(2)]
    pub revoked: Vec<RevokedBackup>,
}

impl MembershipBackup {
    pub fn is_empty(&self) -> bool {
        self.subs.is_empty() && self.publish.is_empty() && self.revoked.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct ChatBackup {
    #[n(0)]
    pub schema: u32,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub db: Vec<u8>,
}

impl Drop for ChatBackup {
    fn drop(&mut self) {
        self.db.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct BackupPayload {
    #[n(0)]
    pub created_at_s: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub node_seed: [u8; 32],
    #[n(2)]
    pub node_name: String,
    #[n(3)]
    pub next_msg: u64,
    #[n(4)]
    pub max_boot: Option<u16>,
    #[n(5)]
    pub network: Option<NetworkBackup>,
    #[n(6)]
    pub peers: Option<Vec<PeerBackup>>,
    #[n(7)]
    pub media: Option<Vec<MediumBackup>>,
    #[cbor(n(8), with = "opt_vec_bytes")]
    pub net_revoked: Option<Vec<Vec<u8>>>,
    // CBOR map key 9 is retired (pre-rc6 legacy invite list).
    #[n(10)]
    pub membership: Option<MembershipBackup>,
    #[n(11)]
    pub chat: Option<ChatBackup>,
    #[n(12)]
    pub invite_serial_floor: Option<u32>,
}

impl Drop for BackupPayload {
    fn drop(&mut self) {
        self.node_seed.zeroize();
        if let Some(media) = &mut self.media {
            for m in media {
                m.key.zeroize();
            }
        }
        if let Some(chat) = &mut self.chat {
            chat.db.zeroize();
        }
    }
}

/// Unencrypted point-in-time node snapshot written by `Request::ExportNode`
/// (spec/app.md §6, spec/backup.md §6) and immediately encrypted into `.tycus`.
#[derive(Clone, Debug, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
pub struct NodeSnapshot {
    #[n(0)]
    pub node_name: String,
    #[n(1)]
    pub next_msg: u64,
    #[n(2)]
    pub max_boot: Option<u16>,
    #[n(3)]
    pub network: Option<NetworkBackup>,
    #[n(4)]
    pub peers: Vec<PeerBackup>,
    #[n(5)]
    pub media: Vec<MediumBackup>,
    #[cbor(n(6), with = "vec_bytes")]
    pub net_revoked: Vec<Vec<u8>>,
    // CBOR map key 7 is retired (pre-rc6 legacy invite list).
    #[n(8)]
    pub membership: MembershipBackup,
    #[n(9)]
    pub invite_serial_floor: Option<u32>,
}

impl NodeSnapshot {
    /// Capture a consistent node snapshot from `store`. When `live_next_msg` is
    /// `Some`, it overrides `store.next_msg()` (the daemon's latest counter).
    ///
    /// Peers on configured QUIC interfaces (`quic_ifaces`) are exported; peers
    /// on configured LoRa interfaces (`lora_ifaces`) and orphaned ephemeral LoRa
    /// radio-neighbor rows are omitted because hardware radio bindings do not
    /// travel in backups (spec/backup.md §1). Non-radio peer rows whose
    /// interface is absent from both sets are refused so a stopped export with a
    /// mismatched `node.conf` never silently drops enrolled QUIC peers.
    pub fn from_store(
        store: &Store,
        node_name: String,
        quic_ifaces: &BTreeSet<InterfaceId>,
        lora_ifaces: &BTreeSet<InterfaceId>,
        live_next_msg: Option<u64>,
    ) -> Result<Self> {
        let next_msg = match live_next_msg {
            Some(n) => n.max(store.next_msg()?),
            None => store.next_msg()?,
        };
        let max_boot = store.max_boot()?;
        let network = store
            .network()?
            .map(|(origination, chain)| NetworkBackup { origination, chain });
        let mut peers = Vec::new();
        let mut unknown: BTreeMap<InterfaceId, usize> = BTreeMap::new();
        for p in store.peers()? {
            if lora_ifaces.contains(&p.link.iface) {
                continue;
            }
            if quic_ifaces.contains(&p.link.iface) {
                peers.push(PeerBackup {
                    iface: p.link.iface.to_string(),
                    node_id: p.link.peer.0,
                    name: p.name,
                    addr: p.addr.map(|a| a.to_string()),
                    dial: p.dial,
                    inviter: p.inviter,
                });
                continue;
            }
            if is_radio_neighbor_fields(
                p.inviter,
                p.dial,
                p.addr.is_some(),
                &p.link.peer.0,
                &p.name,
            ) {
                continue;
            }
            *unknown.entry(p.link.iface).or_default() += 1;
        }
        if !unknown.is_empty() {
            let what: Vec<String> = unknown
                .iter()
                .map(|(i, n)| format!("{i}: {n} enrolled peers"))
                .collect();
            bail!(
                "stored state names interfaces this configuration lacks ({}); \
                 pass --config with the matching node.conf or run `node rename-interface` first",
                what.join("; ")
            );
        }
        let media = store
            .media()?
            .into_iter()
            .map(|m| MediumBackup {
                name: m.name.clone(),
                key: m.key,
                radio: m.radio.to_bytes(),
            })
            .collect();
        let net_revoked = store.net_revoked_raw()?;
        let serial = store.invite_serial_floor()?;
        let MembershipSnapshot {
            subs,
            publish,
            revoked,
        } = store.membership_snapshot()?;
        let membership = MembershipBackup {
            subs: subs
                .into_iter()
                .map(|s: SubSnapshot| SubBackup {
                    tag: s.tag.0,
                    roots: s.roots,
                    cap: s.cap,
                    app: s.app,
                    mailboxes: s.mailboxes,
                    cursor: s.cursor,
                    pulled_from: s.pulled_from,
                })
                .collect(),
            publish: publish
                .into_iter()
                .map(|(tag, cap)| PublishBackup { tag: tag.0, cap })
                .collect(),
            revoked: revoked
                .into_iter()
                .map(|r: RevokedSnapshot| RevokedBackup {
                    tag: r.tag.0,
                    subject: r.subject.0,
                    right: r.right,
                    rev: r.rev,
                })
                .collect(),
        };
        Ok(Self {
            node_name,
            next_msg,
            max_boot,
            network,
            peers,
            media,
            net_revoked,
            invite_serial_floor: (serial > 0).then_some(serial),
            membership,
        })
    }

    pub fn into_payload(
        self,
        node_seed: &[u8; 32],
        created_at_s: u64,
        chat: Option<ChatBackup>,
    ) -> BackupPayload {
        BackupPayload {
            created_at_s,
            node_seed: *node_seed,
            node_name: self.node_name,
            next_msg: self.next_msg,
            max_boot: self.max_boot,
            network: self.network,
            peers: (!self.peers.is_empty()).then_some(self.peers),
            media: (!self.media.is_empty()).then_some(self.media),
            net_revoked: (!self.net_revoked.is_empty()).then_some(self.net_revoked),
            invite_serial_floor: self.invite_serial_floor,
            membership: (!self.membership.is_empty()).then_some(self.membership),
            chat,
        }
    }
}

/// Encode a `NodeSnapshot` into CBOR bytes for `Response::NodeSnapshot`.
pub fn encode_node_snapshot(snap: &NodeSnapshot) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(minicbor::to_vec(snap)?))
}

/// Decode a `NodeSnapshot` received in `Response::NodeSnapshot`.
pub fn decode_node_snapshot(bytes: &[u8]) -> Result<NodeSnapshot> {
    crate::persist::cbor_whole(bytes).context("decoding node snapshot")
}

// ---- STREAM encryption / decryption ------------------------------------

/// Encrypt `payload` into `.tycus` bytes (spec/backup.md §3).
pub fn encrypt_backup(
    payload: &BackupPayload,
    passphrase: &str,
    kdf: KdfParams,
    compress: bool,
) -> Result<Vec<u8>> {
    kdf.validate()?;
    let (compression, plain) = encode_backup_plaintext(payload, compress, MAX_DECOMPRESSED_BYTES)?;
    ensure!(!plain.is_empty(), "backup payload cannot be empty");

    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let key = derive_key(passphrase, &salt, kdf)?;
    let header = encode_header(kdf, compression, &salt);

    let mut out = Vec::with_capacity(
        HEADER_LEN + plain.len() + plain.len().div_ceil(CHUNK_PLAIN_LEN) * AEAD_TAG_LEN,
    );
    out.extend_from_slice(&header);
    encrypt_stream(plain.as_slice(), &mut out, &key, &header)?;
    Ok(out)
}

/// Charge every CBOR byte against the restore limit before it reaches the compressor.
struct LimitedPlaintextWriter<W> {
    inner: W,
    remaining: usize,
}

impl<W: Write> minicbor::encode::Write for LimitedPlaintextWriter<W> {
    type Error = std::io::Error;

    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.remaining = self.remaining.checked_sub(bytes.len()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "backup plaintext exceeds restore size limit",
            )
        })?;
        self.inner.write_all(bytes)
    }
}

fn encode_backup_plaintext(
    payload: &BackupPayload,
    compress: bool,
    limit: usize,
) -> Result<(u8, Zeroizing<Vec<u8>>)> {
    let mut bytes = Zeroizing::new(Vec::new());
    let encode = |inner: &mut dyn Write| {
        minicbor::encode(
            payload,
            LimitedPlaintextWriter {
                inner,
                remaining: limit,
            },
        )
    };
    let compression = if compress {
        let mut encoder = BzEncoder::new(&mut *bytes, Compression::default());
        encode(&mut encoder)?;
        encoder.finish()?;
        COMPRESS_BZIP2
    } else {
        encode(&mut *bytes)?;
        COMPRESS_NONE
    };
    Ok((compression, bytes))
}

fn encrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &[u8; 32],
    aad: &[u8; HEADER_LEN],
) -> Result<()> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_PLAIN_LEN]);
    let mut next_buf = Zeroizing::new(vec![0u8; CHUNK_PLAIN_LEN]);
    let mut cur_len = read_chunk(&mut reader, &mut buf)?;
    ensure!(cur_len > 0, "cannot encrypt empty backup");

    let mut chunk_index: u64 = 0;
    let mut total_written: u64 = HEADER_LEN as u64;
    loop {
        let next_len = if cur_len == CHUNK_PLAIN_LEN {
            read_chunk(&mut reader, &mut next_buf)?
        } else {
            0
        };
        let is_final = next_len == 0;
        let nonce = chunk_nonce(chunk_index, is_final);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &buf[..cur_len],
                    aad,
                },
            )
            .map_err(|_| anyhow!("backup chunk {chunk_index} encryption failed"))?;
        total_written += ct.len() as u64;
        ensure!(
            total_written <= MAX_ENCRYPTED_BYTES,
            "encrypted backup exceeds maximum size of {MAX_ENCRYPTED_BYTES} bytes"
        );
        writer.write_all(&ct)?;
        if is_final {
            break;
        }
        chunk_index += 1;
        std::mem::swap(&mut buf, &mut next_buf);
        cur_len = next_len;
    }
    writer.flush()?;
    Ok(())
}

/// Decrypt and authenticate `.tycus` bytes (spec/backup.md §3).
pub fn decrypt_backup(bytes: &[u8], passphrase: &str) -> Result<BackupPayload> {
    let (compression, plain) = decrypt_chunks(bytes, passphrase)?;
    decompress_and_decode(compression, plain)
}

fn decrypt_chunks(bytes: &[u8], passphrase: &str) -> Result<(u8, Zeroizing<Vec<u8>>)> {
    ensure!(
        (bytes.len() as u64) <= MAX_ENCRYPTED_BYTES,
        "backup file exceeds maximum size of {MAX_ENCRYPTED_BYTES} bytes"
    );
    ensure!(
        bytes.len() >= HEADER_LEN + MIN_CIPHER_LEN,
        "backup file is truncated ({} bytes)",
        bytes.len()
    );
    let header: [u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().expect("HEADER_LEN");
    let (kdf, compression, salt) = decode_header(&header)?;
    let key = derive_key(passphrase, &salt, kdf)?;
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());

    let mut body = &bytes[HEADER_LEN..];
    let mut plain = Zeroizing::new(Vec::with_capacity(body.len()));
    let mut chunk_index: u64 = 0;
    while !body.is_empty() {
        let take = body.len().min(CHUNK_CIPHER_LEN);
        let (chunk, rest) = body.split_at(take);
        let is_final = rest.is_empty();
        ensure!(
            chunk.len() >= MIN_CIPHER_LEN,
            "truncated backup ciphertext at chunk {chunk_index}"
        );
        let nonce = chunk_nonce(chunk_index, is_final);
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: chunk,
                        aad: &header,
                    },
                )
                .map_err(|_| {
                    anyhow!(
                        "backup decryption failed (wrong recovery code/passphrase or corrupted file)"
                    )
                })?,
        );
        plain.extend_from_slice(&pt);
        ensure!(
            plain.len() <= MAX_DECOMPRESSED_BYTES,
            "backup plaintext exceeds maximum size of {MAX_DECOMPRESSED_BYTES} bytes"
        );
        body = rest;
        chunk_index += 1;
    }
    Ok((compression, plain))
}

fn decompress_and_decode(compression: u8, plain: Zeroizing<Vec<u8>>) -> Result<BackupPayload> {
    let cbor = match compression {
        COMPRESS_NONE => plain,
        COMPRESS_BZIP2 => {
            let mut dec = BzDecoder::new(plain.as_slice())
                .take((MAX_DECOMPRESSED_BYTES as u64).saturating_add(1));
            let mut out = Zeroizing::new(Vec::new());
            dec.read_to_end(&mut out)
                .context("decompressing backup payload")?;
            drop(plain);
            ensure!(
                out.len() <= MAX_DECOMPRESSED_BYTES,
                "decompressed backup exceeds maximum size of {MAX_DECOMPRESSED_BYTES} bytes"
            );
            out
        }
        c => bail!("unsupported backup compression {c}"),
    };
    crate::persist::cbor_whole(&cbor).context("decoding backup CBOR payload")
}

/// Read a regular file with a hard byte ceiling enforced *while reading*
/// (defends against FIFO/device inputs and TOCTOU file growth).
fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // `O_NONBLOCK` ensures opening a FIFO/named pipe returns immediately so
        // `meta.is_file()` rejects it instead of blocking indefinitely.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let f = opts
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = f
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    ensure!(
        meta.len() <= max_bytes,
        "file {} exceeds maximum size of {max_bytes} bytes",
        path.display()
    );
    let mut buf = Vec::with_capacity((meta.len() as usize).min(1 << 20));
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        (buf.len() as u64) <= max_bytes,
        "file {} exceeds maximum size of {max_bytes} bytes",
        path.display()
    );
    Ok(buf)
}

/// Read, bound-check, and decrypt a `.tycus` file from disk, dropping the
/// encrypted bytes immediately before decompression to limit peak RAM.
pub fn read_backup_file(path: &Path, passphrase: &str) -> Result<BackupPayload> {
    let bytes = read_bounded_file(path, MAX_ENCRYPTED_BYTES)?;
    let (compression, plain) = decrypt_chunks(&bytes, passphrase)?;
    drop(bytes);
    decompress_and_decode(compression, plain)
}

/// Encrypt and atomically write a `.tycus` file with mode `0600`.
pub fn write_backup_file(
    path: &Path,
    payload: &BackupPayload,
    passphrase: &str,
    kdf: KdfParams,
) -> Result<()> {
    let bytes = encrypt_backup(payload, passphrase, kdf, true)?;
    write_private_atomic(path, &bytes)
}

// ---- Export & Import workflows (spec/backup.md §5–§6) ------------------

/// Summary returned after creating a backup file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportSummary {
    pub node_id: NodeId,
    pub bytes: usize,
    pub has_network: bool,
    pub media_count: usize,
    pub has_chat: bool,
    pub is_origination: bool,
}

/// Options controlling `import_dir`.
#[derive(Clone, Debug)]
pub struct ImportOptions {
    /// Primary QUIC listen address written into `node.conf` (default `[::]:0`).
    pub listen: SocketAddr,
    /// Optional enrollment listener written into `node.conf` (for servers).
    pub enroll: Option<SocketAddr>,
    /// Primary QUIC interface name written into `node.conf` (default `quic0`).
    pub primary_iface: String,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            listen: "[::]:0".parse().expect("valid SocketAddr"),
            enroll: None,
            primary_iface: "quic0".to_owned(),
        }
    }
}

/// Summary returned after restoring a backup file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportSummary {
    pub node_id: NodeId,
    pub node_name: String,
    pub has_network: bool,
    pub is_origination: bool,
    pub media_count: usize,
    pub next_msg: u64,
    pub boot_floor: Option<u16>,
    /// Restored administrator conversations kept as read-only history.
    pub admin_archived: usize,
    pub member_rejoins: usize,
}

struct RemoveOnDrop(PathBuf);
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        // Also clean any SQLite journal/WAL sidecars that could hold unencrypted pages.
        let base = self.0.as_os_str();
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = base.to_os_string();
            sidecar.push(suffix);
            let _ = fs::remove_file(PathBuf::from(sidecar));
        }
    }
}

/// Export a node directory (running or stopped) into an encrypted `.tycus` file
/// (spec/backup.md §4, §6).
pub fn export_dir(
    dir: &Path,
    config_path: Option<&Path>,
    out_path: &Path,
    passphrase: &str,
    kdf: KdfParams,
) -> Result<ExportSummary> {
    let paths = Paths {
        data: dir.to_path_buf(),
    };
    ensure!(
        !dir.join("vault.meta").exists() && !dir.join(".vault_migrating").exists(),
        "data directory {} has an encrypted local vault; unlock it and use live export",
        dir.display()
    );
    ensure!(
        paths.key().exists(),
        "no node key at {}",
        paths.key().display()
    );
    let key = NodeKey::load_or_create(&paths.key())?;
    let conf_path = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join("node.conf"));
    let cfg = NodeConfig::load(&conf_path)?;

    // Prefer live export through `app.sock` if the daemon is running; fall back
    // to opening `node.db` directly when the node is stopped.
    let snap = if paths.socket().exists() {
        match crate::app::Client::connect(&paths.socket(), "backup") {
            Ok(mut client) => {
                let raw = client.export_node()?;
                decode_node_snapshot(&raw)?
            }
            Err(_) => snapshot_stopped(&cfg, &paths)?,
        }
    } else {
        snapshot_stopped(&cfg, &paths)?
    };

    #[cfg(feature = "chat")]
    let chat = if dir.join("chat.db").exists() {
        let seed = key.seed_zeroizing();
        let chat = crate::chat::Chat::open(dir, NodeKey::from_secret_ref(&seed))?;
        let (schema, mut db) = chat.export_sanitized_db_bytes(MAX_DECOMPRESSED_BYTES)?;
        Some(ChatBackup {
            schema,
            db: std::mem::take(&mut *db),
        })
    } else {
        None
    };
    #[cfg(not(feature = "chat"))]
    let chat = None;

    export_from_parts(&key, snap, chat, out_path, passphrase, kdf)
}

/// Export from an already-connected live `Client` and optional `Chat` handle
/// (used by `app-core` on mobile so it reuses its in-process socket pair and
/// chat-thread lock without re-opening `chat.lock`).
#[cfg(feature = "chat")]
pub fn export_live(
    _data_dir: &Path,
    key: &NodeKey,
    client: &mut crate::app::Client,
    chat: Option<&crate::chat::Chat<NodeKey>>,
    out_path: &Path,
    passphrase: &str,
    kdf: KdfParams,
) -> Result<ExportSummary> {
    let raw = client.export_node()?;
    let snap = decode_node_snapshot(&raw)?;

    let chat_backup = match chat {
        Some(ch) => {
            let (schema, mut db) = ch.export_sanitized_db_bytes(MAX_DECOMPRESSED_BYTES)?;
            crate::failpoint::hit("export_after_chat_snapshot");
            Some(ChatBackup {
                schema,
                db: std::mem::take(&mut *db),
            })
        }
        None => None,
    };

    export_from_parts(key, snap, chat_backup, out_path, passphrase, kdf)
}

fn export_from_parts(
    key: &NodeKey,
    snap: NodeSnapshot,
    chat: Option<ChatBackup>,
    out_path: &Path,
    passphrase: &str,
    kdf: KdfParams,
) -> Result<ExportSummary> {
    let node_id = NodeId(key.node_id());
    let has_network = snap.network.is_some();
    let is_origination = snap
        .network
        .as_ref()
        .is_some_and(|n| n.origination == key.public());
    let media_count = snap.media.len();
    let has_chat = chat.is_some();
    let now_s = unix_now_s();
    let seed = key.seed_zeroizing();
    let payload = snap.into_payload(&seed, now_s, chat);
    let encrypted = encrypt_backup(&payload, passphrase, kdf, true)?;
    let bytes = encrypted.len();
    write_private_atomic(out_path, &encrypted)?;
    Ok(ExportSummary {
        node_id,
        bytes,
        has_network,
        media_count,
        has_chat,
        is_origination,
    })
}

fn snapshot_stopped(cfg: &NodeConfig, paths: &Paths) -> Result<NodeSnapshot> {
    let db = cfg.db.clone().unwrap_or_else(|| paths.db());
    ensure!(db.exists(), "no node database at {}", db.display());
    let store =
        Store::open(&db).context("opening node database for export (is the node running?)")?;
    let quic_ifaces: BTreeSet<InterfaceId> = cfg.quic_interfaces().map(|q| q.id.clone()).collect();
    let lora_ifaces: BTreeSet<InterfaceId> = cfg.lora_interfaces().map(|l| l.id.clone()).collect();
    NodeSnapshot::from_store(&store, cfg.name.clone(), &quic_ifaces, &lora_ifaces, None)
}

/// Whether a peer row has the exact shape of an ephemeral LoRa radio-neighbor
/// created by `Daemon::on_bound` (`addr: None`, `dial: false`, `inviter: false`,
/// and `name == "<iface>-<32-char-hex-node-id>"`, even if the interface was
/// later renamed via `node rename-interface`). No QUIC peer can match this
/// shape: `Daemon::on_enroll` caps names at 32 chars, `on_inbound` uses bare
/// 32-char hex, and `choose_gateways` uses `gateway-<8-char-hex>`.
fn is_radio_neighbor_fields(
    inviter: bool,
    dial: bool,
    has_addr: bool,
    node_id: &[u8; 16],
    name: &str,
) -> bool {
    if inviter || dial || has_addr {
        return false;
    }
    let suffix = format!("-{}", crate::config::hex(node_id));
    name.strip_suffix(&suffix)
        .is_some_and(|prefix| InterfaceId::new(prefix).is_ok())
}

fn is_radio_neighbor(pr: &PeerBackup) -> bool {
    is_radio_neighbor_fields(
        pr.inviter,
        pr.dial,
        pr.addr.is_some(),
        &pr.node_id,
        &pr.name,
    )
}

/// Validated, decoded backup ready to commit to disk.
struct ValidatedBackup {
    key: NodeKey,
    node_id: NodeId,
    node_name: String,
    conf_text: String,
    next_msg: u64,
    boot_floor: Option<u16>,
    network: Option<NetworkBackup>,
    is_origination: bool,
    peers: Vec<PeerRow>,
    media: Vec<Medium>,
    net_revoked: Vec<(NodeId, Vec<u8>)>,
    invite_serial_floor: Option<u32>,
    membership: MembershipBackup,
    #[cfg(feature = "chat")]
    chat: Option<ChatBackup>,
}

fn validate_payload(
    mut p: BackupPayload,
    primary_iface: &InterfaceId,
    opts: &ImportOptions,
) -> Result<ValidatedBackup> {
    let key = NodeKey::from_secret_ref(&p.node_seed);
    let node_id = NodeId(key.node_id());

    // Validate single-token node name and pre-build/parse `node.conf` before
    // touching the filesystem (reject whitespace, `#` comments, and controls).
    let node_name = std::mem::take(&mut p.node_name);
    ensure!(
        !node_name.is_empty()
            && !node_name
                .chars()
                .any(|c| c.is_whitespace() || c == '#' || c.is_control()),
        "backup node_name {:?} is not a valid single-token config name",
        node_name
    );
    let mut conf_text = format!(
        "version {CONFIG_VERSION}\nname {}\ninterface {} quic {}\n",
        node_name, primary_iface, opts.listen
    );
    if let Some(enroll) = opts.enroll {
        conf_text.push_str(&format!("enroll {enroll}\n"));
    }
    if cfg!(feature = "chat") {
        conf_text.push_str("unicast_receiver chat\n");
    }
    NodeConfig::parse(&conf_text).context("validating generated node.conf")?;

    let network = p.network.take();

    // Validate network revocations first so chain checks honor them.
    let mut net_revoked = Vec::new();
    let mut revoked_ids = BTreeSet::new();
    if let Some(recs) = p.net_revoked.take() {
        ensure!(
            recs.len() <= MAX_BACKUP_NET_REVOCATIONS,
            "backup contains {} network revocations (maximum is {MAX_BACKUP_NET_REVOCATIONS})",
            recs.len()
        );
        if !recs.is_empty() {
            ensure!(
                network.is_some(),
                "backup contains network revocations without network enrollment"
            );
        }
        let orig = network.as_ref().map(|n| &n.origination);
        for raw in recs {
            let rec =
                NetRevocation::decode(&raw).context("invalid network revocation in backup")?;
            if let Some(orig) = orig {
                ensure!(
                    rec.valid_with(&Ed25519, orig),
                    "network revocation in backup does not verify under origination key"
                );
            }
            revoked_ids.insert(rec.subject);
            net_revoked.push((rec.subject, raw));
        }
    }

    // Validate network enrollment and credential chain (spec/backup.md §5).
    let mut is_origination = false;
    if let Some(net) = &network {
        ensure!(
            !revoked_ids.contains(&node_id),
            "backup node identity is revoked in backup's own network revocation list"
        );
        if net.origination == key.public() {
            ensure!(
                net.chain.is_empty(),
                "origination node backup must have an empty credential chain"
            );
            is_origination = true;
        } else {
            let chain: Vec<Credential> =
                cred::decode_chain(&net.chain).context("decoding backup credential chain")?;
            cred::check_chain(&Ed25519, &key.public(), &chain, &net.origination, &|n| {
                revoked_ids.contains(&n)
            })
            .context("backup credential chain failed verification")?;
        }
    }

    // Validate radio media (unique names, valid radio params).
    let mut media = Vec::new();
    let mut seen_media = BTreeSet::new();
    if let Some(ms) = p.media.take() {
        for mut m in ms {
            check_medium_name(&m.name)?;
            ensure!(
                seen_media.insert(m.name.clone()),
                "duplicate medium {:?} in backup",
                m.name
            );
            let radio = RadioParams::from_bytes(&m.radio)
                .with_context(|| format!("medium {:?} in backup", m.name))?;
            media.push(Medium {
                name: std::mem::take(&mut m.name),
                key: m.key,
                radio,
            });
        }
    }

    // Validate peers, drop ephemeral LoRa radio-neighbor rows (legacy backups
    // exported before LoRa interfaces were excluded at export) and revoked
    // peers, and rebind all surviving QUIC peers onto `primary_iface` since
    // `import_dir` writes a fresh single-interface `node.conf` (spec/backup.md §5).
    let mut seen_raw: BTreeSet<(String, [u8; 16])> = BTreeSet::new();
    let mut by_peer: BTreeMap<[u8; 16], (PeerRow, bool)> = BTreeMap::new();
    if let Some(ps) = p.peers.take() {
        for pr in ps {
            ensure!(
                seen_raw.insert((pr.iface.clone(), pr.node_id)),
                "duplicate peer ({}, {}) in backup",
                pr.iface,
                crate::config::hex(&pr.node_id)
            );
            ensure!(
                pr.node_id != node_id.0,
                "backup peer list contains this node's own id"
            );
            let addr = pr
                .addr
                .as_deref()
                .map(str::parse::<Host>)
                .transpose()
                .context("parsing peer address in backup")?;
            if is_radio_neighbor(&pr) || revoked_ids.contains(&NodeId(pr.node_id)) {
                continue;
            }
            let same_iface = pr.iface == primary_iface.as_str();
            let row = PeerRow {
                link: LinkId::new(primary_iface.clone(), PeerId(pr.node_id)),
                name: pr.name,
                addr,
                dial: pr.dial,
                inviter: pr.inviter,
            };
            let is_human_name =
                |r: &PeerRow| !r.name.is_empty() && r.name != crate::config::hex(&r.link.peer.0);
            if let Some((existing, existing_same)) = by_peer.get_mut(&pr.node_id) {
                // Merge complementary fields across QUIC interfaces instead
                // of discarding attributes from the lower-ranked row.
                let existing_human = is_human_name(existing);
                let new_human = is_human_name(&row);
                existing.inviter = existing.inviter || row.inviter;
                let existing_dialable = existing.dial && existing.addr.is_some();
                let new_dialable = row.dial && row.addr.is_some();
                if (new_dialable && !existing_dialable)
                    || (new_dialable == existing_dialable
                        && row.addr.is_some()
                        && (existing.addr.is_none() || (same_iface && !*existing_same)))
                {
                    existing.dial = row.dial;
                    existing.addr = row.addr;
                }
                if (new_human && !existing_human)
                    || (new_human == existing_human && same_iface && !*existing_same)
                {
                    existing.name = row.name;
                }
                *existing_same = *existing_same || same_iface;
            } else {
                ensure!(
                    by_peer.len() < MAX_BACKUP_PEERS,
                    "backup contains more than {MAX_BACKUP_PEERS} peers"
                );
                by_peer.insert(pr.node_id, (row, same_iface));
            }
        }
    }
    let peers: Vec<PeerRow> = by_peer.into_values().map(|(row, _)| row).collect();
    let dial_count = peers.iter().filter(|r| r.dial).count();
    ensure!(
        dial_count <= MAX_BACKUP_DIAL_PEERS,
        "backup contains {dial_count} dialed peers (maximum is {MAX_BACKUP_DIAL_PEERS})"
    );

    // Validate membership capabilities and revocations.
    let membership = p.membership.take().unwrap_or_default();
    for s in &membership.subs {
        crate::app::check_app_name(&s.app)?;
        ensure!(
            s.roots.len().is_multiple_of(16),
            "bad subscription roots length in backup"
        );
        ensure!(
            s.mailboxes.len().is_multiple_of(16),
            "bad subscription mailboxes length in backup"
        );
        let mailboxes = crate::store::roots_of(&s.mailboxes)
            .context("decoding backup subscription mailboxes")?;
        crate::app::check_mailboxes(&mailboxes, node_id)
            .context("validating backup subscription mailboxes")?;
        if let Some(cur) = &s.cursor {
            ensure!(cur.len() == 24, "bad subscription cursor length in backup");
        }
        if let Some(cap_b) = &s.cap {
            let cap = Capability::decode(cap_b).context("decoding backup subscribe capability")?;
            ensure!(
                cap.valid_with(&Ed25519, GroupTag(s.tag), node_id, Right::Subscribe),
                "subscribe capability in backup failed verification"
            );
        }
    }
    for pb in &membership.publish {
        let cap = Capability::decode(&pb.cap).context("decoding backup publish capability")?;
        ensure!(
            cap.valid_with(&Ed25519, GroupTag(pb.tag), node_id, Right::Publish),
            "publish capability in backup failed verification"
        );
    }
    for rv in &membership.revoked {
        ensure!(
            rv.right == Right::Subscribe as u8 || rv.right == Right::Publish as u8,
            "invalid revocation right {} in backup",
            rv.right
        );
        let rev = Revocation::decode(&rv.rev).context("decoding backup group revocation")?;
        ensure!(
            rev.subject == NodeId(rv.subject)
                && (rev.rights & rv.right) != 0
                && rev.valid_with(&Ed25519, GroupTag(rv.tag)),
            "group revocation in backup failed verification"
        );
    }

    // Validate chat schema version if present.
    #[cfg(feature = "chat")]
    let chat = p.chat.take();
    #[cfg(feature = "chat")]
    if let Some(chat) = &chat {
        let floor = crate::chat::Chat::<NodeKey>::schema_floor();
        let latest = crate::chat::Chat::<NodeKey>::schema_version();
        ensure!(
            (floor..=latest).contains(&chat.schema),
            "backup chat.db schema {} is not supported by this build ({floor}..={latest})",
            chat.schema
        );
        ensure!(!chat.db.is_empty(), "backup chat.db image is empty");
    }

    ensure!(
        p.next_msg <= MAX_SAFE_NEXT_MSG,
        "backup next_msg {} exceeds safe counter ceiling",
        p.next_msg
    );
    let now_ms = unix_now_ms();
    let next_msg = p.next_msg.saturating_add(NEXT_MSG_JUMP).max(now_ms);
    ensure!(
        next_msg <= (i64::MAX as u64) - 1_000_000_000,
        "computed next_msg {next_msg} exceeds SQLite i64 headroom"
    );
    let boot_floor = p.max_boot.map(|b| b.wrapping_add(BOOT_JUMP));

    Ok(ValidatedBackup {
        key,
        node_id,
        node_name,
        conf_text,
        next_msg,
        boot_floor,
        network,
        is_origination,
        peers,
        media,
        net_revoked,
        invite_serial_floor: p.invite_serial_floor,
        membership,
        #[cfg(feature = "chat")]
        chat,
    })
}

/// Restore an encrypted backup as a new node directory (spec/backup.md §5).
///
/// Stage and validate all files in a private sibling directory, then publish
/// them together. An existing destination, including an empty directory or a
/// dangling symlink, belongs to its owner and cannot be replaced by import.
pub fn import_dir(
    dir: &Path,
    in_path: &Path,
    passphrase: &str,
    opts: ImportOptions,
) -> Result<ImportSummary> {
    import_dir_inner(dir, in_path, passphrase, opts, None)
}

/// Restore an encrypted `.tycus` backup file into a freshly encrypted new vault
/// directory (spec/backup.md §5, spec/vault.md §6).
#[cfg(feature = "at-rest")]
pub fn import_dir_encrypted(
    dir: &Path,
    in_path: &Path,
    passphrase: &str,
    opts: ImportOptions,
    meta: &crate::vault::VaultMeta,
    keys: &crate::vault::VaultKeys,
) -> Result<ImportSummary> {
    meta.verify_keys(keys)?;
    import_dir_inner(dir, in_path, passphrase, opts, Some((meta, keys)))
}

fn import_dir_inner(
    dir: &Path,
    in_path: &Path,
    passphrase: &str,
    opts: ImportOptions,
    #[cfg(feature = "at-rest")] vault: Option<(&crate::vault::VaultMeta, &crate::vault::VaultKeys)>,
    #[cfg(not(feature = "at-rest"))] vault: Option<()>,
) -> Result<ImportSummary> {
    use std::os::unix::fs::PermissionsExt as _;

    let name = dir
        .file_name()
        .context("restore requires a new directory name")?;
    match fs::symlink_metadata(dir) {
        Ok(_) => bail!(
            "restore destination {} already exists; choose a new path",
            dir.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e)
                .with_context(|| format!("checking restore destination {}", dir.display()));
        }
    }
    let primary_iface = InterfaceId::new(&opts.primary_iface)?;
    let payload = read_backup_file(in_path, passphrase)?;
    let valid = validate_payload(payload, &primary_iface, &opts)?;

    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let parent_fd = fs::File::open(parent)?;
    let stage = tempfile::Builder::new()
        .prefix(".tycus-restore-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let stage_dir = stage.path();
    ensure!(
        stage_dir.metadata()?.permissions().mode() & 0o077 == 0,
        "restore staging directory is not private"
    );
    let stage_paths = Paths {
        data: stage_dir.to_owned(),
    };
    let stage_conf = stage_dir.join("node.conf");

    // 1. Write node.key (mode 0600; wrapped if encrypted) and node.conf (mode 0600).
    let seed = valid.key.seed_zeroizing();
    #[cfg(feature = "at-rest")]
    if let Some((_, keys)) = vault {
        let wrapped = NodeKey::wrap_seed(&seed, &keys.identity, &keys.vault_id)?;
        write_private_atomic(&stage_paths.key(), &wrapped)?;
    } else {
        write_private_atomic(&stage_paths.key(), seed.as_ref())?;
    }
    #[cfg(not(feature = "at-rest"))]
    {
        let _ = vault;
        write_private_atomic(&stage_paths.key(), seed.as_ref())?;
    }
    write_private_atomic(&stage_conf, valid.conf_text.as_bytes())?;

    // 2. Recover chat first so archived or closed/superseded groups never
    // regain daemon membership (spec/backup.md §5, spec/vault.md §6).
    #[cfg(feature = "chat")]
    let (admin_archived, closed_member, member_rejoins) = if let Some(chat_backup) = valid.chat {
        let stage_chat = stage_dir.join("chat.db");
        #[cfg(feature = "at-rest")]
        if let Some((_, keys)) = vault {
            // Mandatory defensive validation and SQLCipher export directly from
            // memory so plaintext chat history never hits disk (spec/vault.md §6).
            let plain_conn = crate::chat::Chat::<NodeKey>::validate_imported_bytes(
                &chat_backup.db,
                chat_backup.schema,
            )?;
            crate::vault::export_plaintext_conn_to_encrypted(
                &plain_conn,
                &stage_chat,
                &keys.chat_db,
                true,
            )?;
            drop(plain_conn);
            let mut chat = crate::chat::Chat::open_encrypted(
                stage_dir,
                NodeKey::from_secret_ref(&seed),
                &keys.chat_db,
            )?;
            let rec = chat.recover_after_import()?;
            drop(chat);
            (rec.admin_archived, rec.closed_member, rec.member_rejoins)
        } else {
            write_private_atomic(&stage_chat, &chat_backup.db)?;
            crate::chat::Chat::<NodeKey>::validate_imported_db(&stage_chat, chat_backup.schema)?;
            let mut chat = crate::chat::Chat::open(stage_dir, NodeKey::from_secret_ref(&seed))?;
            let rec = chat.recover_after_import()?;
            drop(chat);
            (rec.admin_archived, rec.closed_member, rec.member_rejoins)
        }
        #[cfg(not(feature = "at-rest"))]
        {
            write_private_atomic(&stage_chat, &chat_backup.db)?;
            crate::chat::Chat::<NodeKey>::validate_imported_db(&stage_chat, chat_backup.schema)?;
            let mut chat = crate::chat::Chat::open(stage_dir, NodeKey::from_secret_ref(&seed))?;
            let rec = chat.recover_after_import()?;
            drop(chat);
            (rec.admin_archived, rec.closed_member, rec.member_rejoins)
        }
    } else {
        (BTreeSet::<GroupTag>::new(), BTreeSet::<GroupTag>::new(), 0)
    };
    #[cfg(not(feature = "chat"))]
    let (admin_archived, closed_member, member_rejoins) =
        (BTreeSet::<GroupTag>::new(), BTreeSet::<GroupTag>::new(), 0);

    // 3. Initialize node.db in one atomic transaction inside staging.
    {
        #[cfg(feature = "at-rest")]
        let mut store = match vault {
            Some((_, keys)) => Store::open_with_key(&stage_paths.db(), &keys.node_db)?,
            None => Store::open(&stage_paths.db())?,
        };
        #[cfg(not(feature = "at-rest"))]
        let mut store = Store::open(&stage_paths.db())?;
        store.step(|t| {
            if let Some(net) = &valid.network {
                t.put_network(&net.origination, &net.chain)?;
            }
            if valid.is_origination {
                t.set_delegated_enroll_paused(true)?;
            }
            for peer in &valid.peers {
                t.add_peer(peer)?;
            }
            for m in &valid.media {
                t.put_medium(m)?;
            }
            for (subject, raw) in &valid.net_revoked {
                t.put_net_revoked(&subject.0, raw)?;
            }
            if let Some(floor) = valid.invite_serial_floor {
                t.set_invite_serial_floor(floor)?;
            }
            for s in &valid.membership.subs {
                let tag = GroupTag(s.tag);
                if admin_archived.contains(&tag) || closed_member.contains(&tag) {
                    continue;
                }
                t.put_sub_row(&tag, &s.roots, s.cap.as_deref())?;
                let cursor = s.cursor.as_ref().map(|c| {
                    (
                        NodeId(c[..16].try_into().expect("16")),
                        mesh_core::MsgId(c[16..24].try_into().expect("8")),
                    )
                });
                let sub_app = SubApp {
                    app: s.app.clone(),
                    mailboxes: crate::store::roots_of(&s.mailboxes)?,
                    cursor,
                    pulled_from: s.pulled_from.map(NodeId),
                };
                t.put_sub_app(&tag, &sub_app)?;
            }
            for pb in &valid.membership.publish {
                let tag = GroupTag(pb.tag);
                if !admin_archived.contains(&tag) && !closed_member.contains(&tag) {
                    t.put_publish_row(&tag, &pb.cap)?;
                }
            }
            for rv in &valid.membership.revoked {
                t.put_revoked_row(&GroupTag(rv.tag), &NodeId(rv.subject), rv.right, &rv.rev)?;
            }
            let next_i64 = i64::try_from(valid.next_msg)?;
            t.put(RESET_NEXT_MSG, &next_i64.to_be_bytes())?;
            if let Some(floor) = valid.boot_floor {
                t.put(BACKUP_BOOT_FLOOR, &floor.to_be_bytes())?;
            }
            Ok(())
        })?;
    }

    #[cfg(feature = "at-rest")]
    if let Some((meta, _)) = vault {
        meta.save(stage_dir)?;
    }

    let _ = fs::remove_file(stage_dir.join("chat.lock"));

    // Close both databases before syncing their final files and directory entries.
    for entry in fs::read_dir(stage_dir)? {
        fs::File::open(entry?.path())?.sync_all()?;
    }
    fs::File::open(stage_dir)?.sync_all()?;
    crate::failpoint::hit("restore_before_publish");
    publish_restore(
        &parent_fd,
        stage_dir.file_name().expect("named staging directory"),
        name,
    )
    .with_context(|| {
        format!(
            "publishing restore at {} (destination must be a new path)",
            dir.display()
        )
    })?;
    // The stage path no longer belongs to us after the rename.
    let _ = stage.keep();
    crate::failpoint::hit("restore_after_publish");
    parent_fd.sync_all().with_context(|| {
        format!(
            "restore published at {}, but syncing its parent failed",
            dir.display()
        )
    })?;

    Ok(ImportSummary {
        node_id: valid.node_id,
        node_name: valid.node_name,
        has_network: valid.network.is_some(),
        is_origination: valid.is_origination,
        media_count: valid.media.len(),
        next_msg: valid.next_msg,
        boot_floor: valid.boot_floor,
        admin_archived: admin_archived.len(),
        member_rejoins,
    })
}

/// An ordinary rename can replace an empty directory created after our preflight.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn publish_restore(
    parent: &fs::File,
    stage: &std::ffi::OsStr,
    dest: &std::ffi::OsStr,
) -> std::io::Result<()> {
    use rustix::fs::{RenameFlags, renameat_with};
    Ok(renameat_with(
        parent,
        stage,
        parent,
        dest,
        RenameFlags::NOREPLACE,
    )?)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn publish_restore(_: &fs::File, _: &std::ffi::OsStr, _: &std::ffi::OsStr) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic no-replace directory rename is unavailable on this platform",
    ))
}

// ---- Helpers -----------------------------------------------------------

fn unix_now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn unique_temp_path(dir: &Path, suffix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    dir.join(format!(".tmp-{}-{suffix}", crate::config::hex(&rnd)))
}

#[cfg(unix)]
fn verify_private_file(f: &fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let mode = f.metadata()?.mode() & 0o777;
    ensure!(
        mode & 0o077 == 0,
        "file {} has non-private permissions {:03o} (filesystem may not enforce Unix permissions)",
        path.display(),
        mode
    );
    Ok(())
}

fn fsync_dir(dir: &Path) {
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = unique_temp_path(parent, "backup");
    let _guard = RemoveOnDrop(tmp.clone());

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    #[cfg(unix)]
    verify_private_file(&f, &tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);

    fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    fsync_dir(parent);
    Ok(())
}

// ---- minicbor byte-array helpers ---------------------------------------

mod opt_bytes {
    use minicbor::{Decoder, Encoder};

    pub fn encode<C, W: minicbor::encode::Write>(
        v: &Option<Vec<u8>>,
        e: &mut Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match v {
            Some(b) => e.bytes(b)?.ok(),
            None => e.null()?.ok(),
        }
    }

    pub fn decode<C>(
        d: &mut Decoder<'_>,
        _: &mut C,
    ) -> Result<Option<Vec<u8>>, minicbor::decode::Error> {
        if d.datatype()? == minicbor::data::Type::Null {
            d.null()?;
            return Ok(None);
        }
        Ok(Some(d.bytes()?.to_vec()))
    }
}

mod opt_bytes16 {
    use minicbor::{Decoder, Encoder};

    pub fn encode<C, W: minicbor::encode::Write>(
        v: &Option<[u8; 16]>,
        e: &mut Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match v {
            Some(b) => e.bytes(b)?.ok(),
            None => e.null()?.ok(),
        }
    }

    pub fn decode<C>(
        d: &mut Decoder<'_>,
        _: &mut C,
    ) -> Result<Option<[u8; 16]>, minicbor::decode::Error> {
        if d.datatype()? == minicbor::data::Type::Null {
            d.null()?;
            return Ok(None);
        }
        let b = d.bytes()?;
        b.try_into()
            .map(Some)
            .map_err(|_| minicbor::decode::Error::message("expected 16 bytes"))
    }
}

mod vec_bytes {
    use minicbor::{Decoder, Encoder};

    pub fn encode<C, W: minicbor::encode::Write>(
        v: &[Vec<u8>],
        e: &mut Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(v.len() as u64)?;
        for item in v {
            e.bytes(item)?;
        }
        Ok(())
    }

    pub fn decode<C>(
        d: &mut Decoder<'_>,
        _: &mut C,
    ) -> Result<Vec<Vec<u8>>, minicbor::decode::Error> {
        let Some(len) = d.array()? else {
            return Err(minicbor::decode::Error::message(
                "indefinite array not supported",
            ));
        };
        let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0).min(1024));
        for _ in 0..len {
            out.push(d.bytes()?.to_vec());
        }
        Ok(out)
    }
}

mod opt_vec_bytes {
    use minicbor::{Decoder, Encoder};

    pub fn encode<C, W: minicbor::encode::Write>(
        v: &Option<Vec<Vec<u8>>>,
        e: &mut Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match v {
            Some(items) => {
                e.array(items.len() as u64)?;
                for item in items {
                    e.bytes(item)?;
                }
                Ok(())
            }
            None => e.null()?.ok(),
        }
    }

    pub fn decode<C>(
        d: &mut Decoder<'_>,
        _: &mut C,
    ) -> Result<Option<Vec<Vec<u8>>>, minicbor::decode::Error> {
        if d.datatype()? == minicbor::data::Type::Null {
            d.null()?;
            return Ok(None);
        }
        let Some(len) = d.array()? else {
            return Err(minicbor::decode::Error::message(
                "indefinite array not supported",
            ));
        };
        let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0).min(1024));
        for _ in 0..len {
            out.push(d.bytes()?.to_vec());
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> KdfParams {
        KdfParams {
            m_cost_kib: MIN_M_COST_KIB,
            t_cost: MIN_T_COST,
            p_cost: 1,
        }
    }

    fn sample_payload(extra_chat_bytes: usize) -> BackupPayload {
        BackupPayload {
            created_at_s: 1_764_000_000,
            node_seed: [0x11; 32],
            node_name: "alice-phone".into(),
            next_msg: 42,
            max_boot: Some(7),
            network: Some(NetworkBackup {
                origination: [0x22; 32],
                chain: vec![0x33; 134],
            }),
            peers: Some(vec![PeerBackup {
                iface: "quic0".into(),
                node_id: [0x44; 16],
                name: "home".into(),
                addr: Some("home.example.com:7001".into()),
                dial: true,
                inviter: true,
            }]),
            media: Some(vec![MediumBackup {
                name: "us915".into(),
                key: [0x55; 32],
                radio: RadioParams {
                    frequency_hz: 915_000_000,
                    bandwidth_hz: 125_000,
                    spreading_factor: 9,
                    coding_rate: 5,
                    duty: 10_000,
                }
                .to_bytes(),
            }]),
            net_revoked: Some(vec![vec![0x66; 82]]),
            invite_serial_floor: None,
            membership: None,
            chat: (extra_chat_bytes > 0).then(|| ChatBackup {
                schema: 16,
                db: (0..extra_chat_bytes).map(|i| (i % 251) as u8).collect(),
            }),
        }
    }

    #[test]
    fn export_enforces_restore_limit_before_compression() -> Result<()> {
        let mut payload = sample_payload(8 * 1024);
        let limit = minicbor::to_vec(&payload)?.len();
        for compress in [false, true] {
            let (kind, bytes) = encode_backup_plaintext(&payload, compress, limit)?;
            if compress {
                assert!(bytes.len() < limit);
            }
            assert_eq!(decompress_and_decode(kind, bytes)?, payload);
        }

        payload.chat.as_mut().unwrap().db.push(0);
        assert_eq!(minicbor::to_vec(&payload)?.len(), limit + 1);
        for compress in [false, true] {
            let err = encode_backup_plaintext(&payload, compress, limit).unwrap_err();
            assert_eq!(
                err.root_cause().to_string(),
                "backup plaintext exceeds restore size limit"
            );
        }
        Ok(())
    }

    const TEST_INVITE_SECRET: [u8; 16] = [0xab; 16];

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fn publish_refuses_paths_claimed_during_staging() -> Result<()> {
        use std::os::unix::fs::{MetadataExt as _, symlink};
        let tmp = tempfile::tempdir()?;
        let parent = fs::File::open(tmp.path())?;
        let stage = tmp.path().join("stage");
        fs::create_dir(&stage)?;
        fs::write(stage.join("complete"), b"ready")?;

        // Model another process claiming the requested name after preflight.
        let empty = tmp.path().join("empty");
        fs::create_dir(&empty)?;
        let inode = empty.metadata()?.ino();
        let dangling = tmp.path().join("link");
        symlink("missing", &dangling)?;
        for name in ["empty", "link"] {
            assert!(publish_restore(&parent, "stage".as_ref(), name.as_ref()).is_err());
        }
        assert_eq!(empty.metadata()?.ino(), inode);
        assert!(fs::read_dir(&empty)?.next().is_none());
        assert_eq!(fs::read_link(dangling)?, Path::new("missing"));
        assert_eq!(fs::read(stage.join("complete"))?, b"ready");
        Ok(())
    }

    #[test]
    fn import_pauses_delegated_enrollment_only_for_origination_nodes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let kdf = fast_kdf();
        let code = generate_recovery_code();

        // Origination node backup pauses delegated enrollment on restore.
        let orig_key = NodeKey::from_secret([0x33; 32]);
        let orig_payload = BackupPayload {
            created_at_s: 1_764_000_000,
            node_seed: orig_key.seed(),
            node_name: "origin".into(),
            next_msg: 42,
            max_boot: None,
            network: Some(NetworkBackup {
                origination: orig_key.public(),
                chain: Vec::new(),
            }),
            peers: None,
            media: None,
            net_revoked: None,
            invite_serial_floor: Some(12),
            membership: None,
            chat: None,
        };
        let orig_bak = tmp.path().join("origin.tycus");
        write_backup_file(&orig_bak, &orig_payload, &code, kdf)?;

        let orig_dir = tmp.path().join("restored-origin");
        let orig_sum = import_dir(&orig_dir, &orig_bak, &code, ImportOptions::default())?;
        assert!(orig_sum.is_origination);
        let orig_store = Store::open(&orig_dir.join("node.db"))?;
        assert!(orig_store.delegated_enroll_paused()?);
        assert_eq!(orig_store.invite_serial_floor()?, 12);

        // Non-origination member backup must not set the hold.
        let member_key = NodeKey::from_secret([0x55; 32]);
        let member_cred = Credential::issue(
            &crate::crypto::KeySigner(&orig_key),
            member_key.public(),
            0,
            1,
        );
        let member_payload = BackupPayload {
            created_at_s: 1_764_000_000,
            node_seed: member_key.seed(),
            node_name: "member".into(),
            next_msg: 10,
            max_boot: None,
            network: Some(NetworkBackup {
                origination: orig_key.public(),
                chain: cred::encode_chain(&[member_cred]),
            }),
            peers: None,
            media: None,
            net_revoked: None,
            invite_serial_floor: None,
            membership: None,
            chat: None,
        };
        let member_bak = tmp.path().join("member.tycus");
        write_backup_file(&member_bak, &member_payload, &code, kdf)?;
        let member_dir = tmp.path().join("restored-member");
        let member_sum = import_dir(&member_dir, &member_bak, &code, ImportOptions::default())?;
        assert!(!member_sum.is_origination);
        let member_store = Store::open(&member_dir.join("node.db"))?;
        assert!(!member_store.delegated_enroll_paused()?);
        Ok(())
    }

    #[test]
    fn live_snapshot_exports_only_the_serial_floor() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut store = Store::open(&tmp.path().join("node.db"))?;
        store.step(|t| t.add_invite(&TEST_INVITE_SECRET, 1, 2_000_000_000, None))?;
        let quic_ifaces: BTreeSet<InterfaceId> = [InterfaceId::new("quic0")?].into();
        let lora_ifaces: BTreeSet<InterfaceId> = BTreeSet::new();
        let snap =
            NodeSnapshot::from_store(&store, "issuer".into(), &quic_ifaces, &lora_ifaces, None)?;
        let raw = encode_node_snapshot(&snap)?;
        assert!(!raw.windows(16).any(|window| window == TEST_INVITE_SECRET));
        let current = decode_node_snapshot(&raw)?;

        // An rc6 daemon emits retired key 7 (`[]`) alongside key 9 (`invite_serial_floor`);
        // minicbor skips the unknown key and reads key 9 cleanly.
        let mut e = minicbor::Encoder::new(Vec::new());
        e.map(8)?;
        e.u8(0)?.str("issuer")?;
        e.u8(1)?.u64(42)?;
        for key in [4, 5, 6, 7] {
            e.u8(key)?.array(0)?;
        }
        e.u8(8)?.encode(MembershipBackup::default())?;
        e.u8(9)?.u32(12)?;
        let from_rc6 = decode_node_snapshot(e.writer())?;

        for (snapshot, floor) in [(current, 1), (from_rc6, 12)] {
            let payload = snapshot.into_payload(&[0x11; 32], 1, None);
            assert_eq!(payload.invite_serial_floor, Some(floor));
            let cbor = minicbor::to_vec(payload)?;
            let mut d = minicbor::Decoder::new(&cbor);
            for _ in 0..d.map()?.unwrap() {
                assert_ne!(d.u32()?, 9, "new exports must omit retired invite records");
                d.skip()?;
            }
        }
        Ok(())
    }

    #[test]
    fn recovery_code_format_and_normalization() {
        let code = generate_recovery_code();
        assert_eq!(code.len(), 35);
        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 6);
        for g in &groups {
            assert_eq!(g.len(), 5);
            assert!(g.bytes().all(|b| b.is_ascii_digit()));
        }
        // Hyphenated, spaced, and bare 30 digits all normalize identically.
        let bare: String = code.chars().filter(char::is_ascii_digit).collect();
        let spaced = groups.join(" ");
        assert_eq!(normalize_passphrase(&code), bare.as_bytes());
        assert_eq!(normalize_passphrase(&spaced), bare.as_bytes());
        assert_eq!(normalize_passphrase(&bare), bare.as_bytes());
        assert_eq!(
            normalize_passphrase(&format!("  {code}\n")),
            bare.as_bytes()
        );

        // Custom passphrases (not 30 digits) are passed verbatim.
        assert_eq!(normalize_passphrase("my-secret-pass"), b"my-secret-pass");
        assert_eq!(normalize_passphrase("12345-67890"), b"12345-67890");
    }

    #[test]
    fn kdf_bounds_enforced() {
        assert!(KdfParams::default().validate().is_ok());
        assert!(KdfParams::low_mem().validate().is_ok());
        assert!(
            KdfParams {
                m_cost_kib: MIN_M_COST_KIB - 1,
                ..fast_kdf()
            }
            .validate()
            .is_err()
        );
        assert!(
            KdfParams {
                m_cost_kib: MAX_M_COST_KIB + 1,
                ..fast_kdf()
            }
            .validate()
            .is_err()
        );
        assert!(
            KdfParams {
                t_cost: MIN_T_COST - 1,
                ..fast_kdf()
            }
            .validate()
            .is_err()
        );
        assert!(
            KdfParams {
                t_cost: MAX_T_COST + 1,
                ..fast_kdf()
            }
            .validate()
            .is_err()
        );
        assert!(
            KdfParams {
                p_cost: 0,
                ..fast_kdf()
            }
            .validate()
            .is_err()
        );
        assert!(
            KdfParams {
                p_cost: MAX_P_COST + 1,
                ..fast_kdf()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn encrypt_decrypt_roundtrip_single_and_multi_chunk() {
        let code = generate_recovery_code();
        // Small (single chunk, compressed + uncompressed) and multi-chunk (> 64 KiB).
        for (extra, compress) in [(0, true), (0, false), (150_000, false), (150_000, true)] {
            let p = sample_payload(extra);
            let ct = encrypt_backup(&p, &code, fast_kdf(), compress).unwrap();
            assert_eq!(&ct[0..8], MAGIC);
            assert_eq!(ct[8], FORMAT_VERSION);
            assert_eq!(ct[9], KDF_ARGON2ID);
            assert_eq!(
                ct[19],
                if compress {
                    COMPRESS_BZIP2
                } else {
                    COMPRESS_NONE
                }
            );
            // Decrypt with bare digits (no hyphens) to prove normalization matches.
            let bare: String = code.chars().filter(char::is_ascii_digit).collect();
            let got = decrypt_backup(&ct, &bare).unwrap();
            assert_eq!(got, p);
        }
    }

    #[test]
    fn wrong_passphrase_header_tamper_and_truncation_rejected() {
        let code = generate_recovery_code();
        let p = sample_payload(80_000);
        let ct = encrypt_backup(&p, &code, fast_kdf(), false).unwrap();
        assert!(ct.len() > HEADER_LEN + CHUNK_CIPHER_LEN);

        // Wrong passphrase.
        assert!(decrypt_backup(&ct, &generate_recovery_code()).is_err());

        // Tampered header AAD (flip compression or m_cost byte).
        let mut bad_hdr = ct.clone();
        bad_hdr[19] ^= 1;
        assert!(decrypt_backup(&bad_hdr, &code).is_err());

        // Tampered ciphertext byte.
        let mut bad_ct = ct.clone();
        bad_ct[HEADER_LEN + 5] ^= 0x80;
        assert!(decrypt_backup(&bad_ct, &code).is_err());

        // Truncated at chunk 0 boundary (final_flag mismatch).
        let trunc = &ct[..HEADER_LEN + CHUNK_CIPHER_LEN];
        assert!(decrypt_backup(trunc, &code).is_err());

        // Trailing garbage byte.
        let mut extra = ct.clone();
        extra.push(0);
        assert!(decrypt_backup(&extra, &code).is_err());

        // Bad magic.
        let mut bad_magic = ct.clone();
        bad_magic[0] = b'X';
        assert!(decrypt_backup(&bad_magic, &code).is_err());
    }

    #[test]
    fn security_hardening_payload_validation_and_snapshot_confinement() {
        let iface = InterfaceId::new("quic0").unwrap();
        let opts = ImportOptions::default();

        // M4: `#` comment injection in `node_name` is refused.
        let mut bad_name = sample_payload(0);
        bad_name.network = None;
        bad_name.net_revoked = None;
        bad_name.node_name = "alice#comment".into();
        assert!(validate_payload(bad_name, &iface, &opts).is_err());

        // M4: `net_revoked` without network enrollment is refused.
        let mut bad_rev = sample_payload(0);
        bad_rev.network = None;
        assert!(validate_payload(bad_rev, &iface, &opts).is_err());

        // M4: `next_msg` near `i64::MAX` is refused rather than clamped.
        let mut huge_next = sample_payload(0);
        huge_next.network = None;
        huge_next.net_revoked = None;
        huge_next.next_msg = i64::MAX as u64;
        assert!(validate_payload(huge_next, &iface, &opts).is_err());

        // M6: `Store::max_boot` honors 16-bit RFC 1982 wraparound.
        let tmp = tempfile::tempdir().unwrap();
        let st_path = tmp.path().join("boot.db");
        let mut st = Store::open(&st_path).unwrap();
        st.step(|t| {
            t.put(BACKUP_BOOT_FLOOR, &65530u16.to_be_bytes())?;
            t.put("boot:r0", &20u16.to_be_bytes())
        })
        .unwrap();
        assert_eq!(st.max_boot().unwrap(), Some(20));
    }

    #[cfg(feature = "chat")]
    #[test]
    fn imported_chat_db_with_trigger_is_rejected_without_touching_target_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("evil.db");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
                 INSERT INTO meta VALUES ('schema', '16');
                 CREATE TABLE t (x INTEGER);
                 CREATE TRIGGER evil AFTER INSERT ON t BEGIN SELECT 1; END;",
            )
            .unwrap();
        }
        let db_bytes = fs::read(&db_path).unwrap();

        let key = NodeKey::from_secret([0x77; 32]);
        let payload = BackupPayload {
            created_at_s: 1_700_000_000,
            node_seed: key.seed(),
            node_name: "evil".into(),
            next_msg: 1,
            max_boot: None,
            network: None,
            peers: None,
            media: None,
            net_revoked: None,
            invite_serial_floor: None,
            membership: None,
            chat: Some(ChatBackup {
                schema: crate::chat::Chat::<NodeKey>::schema_version(),
                db: db_bytes,
            }),
        };
        let bak_path = tmp.path().join("evil.tycus");
        let code = generate_recovery_code();
        write_backup_file(&bak_path, &payload, &code, fast_kdf()).unwrap();

        let target = tmp.path().join("target");
        let err = import_dir(&target, &bak_path, &code, ImportOptions::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("forbidden SQLite objects"),
            "unexpected error: {err:#}"
        );
        // Target directory must remain completely untouched (atomic staging).
        assert!(!target.exists());
    }

    #[test]
    fn import_rejects_invalid_subscription_mailboxes() {
        let tmp = tempfile::tempdir().unwrap();
        let key = NodeKey::from_secret([0x55; 32]);
        let self_id = NodeId(key.node_id());
        let mb1 = NodeId([0xB1; 16]);
        let nine: Vec<NodeId> = (1..=9u8).map(|i| NodeId([i; 16])).collect();
        let code = generate_recovery_code();

        for (label, bad_mbs) in [
            ("self", vec![self_id]),
            ("dup", vec![mb1, mb1]),
            ("over_cap", nine),
        ] {
            let payload = BackupPayload {
                created_at_s: 1_700_000_000,
                node_seed: key.seed(),
                node_name: "badmb".into(),
                next_msg: 1,
                max_boot: None,
                network: None,
                peers: None,
                media: None,
                net_revoked: None,
                invite_serial_floor: None,
                membership: Some(MembershipBackup {
                    subs: vec![SubBackup {
                        tag: [0xAA; 16],
                        roots: mb1.0.to_vec(),
                        cap: None,
                        app: "chat".into(),
                        mailboxes: crate::store::roots_bytes(&bad_mbs),
                        cursor: None,
                        pulled_from: None,
                    }],
                    publish: Vec::new(),
                    revoked: Vec::new(),
                }),
                #[cfg(feature = "chat")]
                chat: None,
            };
            let bak = tmp.path().join(format!("{label}.tycus"));
            write_backup_file(&bak, &payload, &code, fast_kdf()).unwrap();
            let target = tmp.path().join(format!("target_{label}"));
            let err = import_dir(&target, &bak, &code, ImportOptions::default()).unwrap_err();
            assert!(
                format!("{err:#}").contains("validating backup subscription mailboxes"),
                "{label}: unexpected error {err:#}"
            );
            assert!(!target.exists());
        }
    }

    #[test]
    fn export_excludes_lora_peers_and_keeps_quic_peers_and_boot_floor() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("src");
        crate::daemon::create_data_dir(&src)?;
        let _key = NodeKey::load_or_create(&src.join("node.key"))?;
        let conf = format!(
            "version {CONFIG_VERSION}\n\
             name phone\n\
             interface quic0 quic [::]:0\n\
             interface rnode-903d-ble lora app ble:AA:BB:CC:DD:EE:FF txp 14 medium us915\n\
             interface wisblock-rak4631-usb lora app usb:239a:8029 txp 14 addr 2 medium us915 off\n"
        );
        fs::write(src.join("node.conf"), conf)?;

        let home_id = [0x10; 16];
        let radio_only_id = [0x20; 16];
        {
            let mut store = Store::open(&src.join("node.db"))?;
            store.step(|t| {
                t.put("boot:rnode-903d-ble", &12u16.to_be_bytes())?;
                t.put("boot:wisblock-rak4631-usb", &25u16.to_be_bytes())?;
                t.add_peer(&PeerRow {
                    link: LinkId::new(InterfaceId::new("quic0")?, PeerId(home_id)),
                    name: "home".into(),
                    addr: Some("home.example.com:7001".parse()?),
                    dial: true,
                    inviter: true,
                })?;
                // Same neighbor bound over BLE, plus a second neighbor over USB.
                t.add_peer(&PeerRow {
                    link: LinkId::new(InterfaceId::new("rnode-903d-ble")?, PeerId(home_id)),
                    name: format!("rnode-903d-ble-{}", crate::config::hex(&home_id)),
                    addr: None,
                    dial: false,
                    inviter: false,
                })?;
                t.add_peer(&PeerRow {
                    link: LinkId::new(
                        InterfaceId::new("wisblock-rak4631-usb")?,
                        PeerId(radio_only_id),
                    ),
                    name: format!(
                        "wisblock-rak4631-usb-{}",
                        crate::config::hex(&radio_only_id)
                    ),
                    addr: None,
                    dial: false,
                    inviter: false,
                })?;
                Ok(())
            })?;
        }

        let bak = tmp.path().join("phone.tycus");
        let code = generate_recovery_code();
        export_dir(&src, None, &bak, &code, fast_kdf())?;
        let payload = read_backup_file(&bak, &code)?;

        assert_eq!(payload.max_boot, Some(25));
        let peers = payload.peers.as_deref().unwrap_or(&[]);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].iface, "quic0");
        assert_eq!(peers[0].node_id, home_id);
        assert!(peers[0].inviter);
        Ok(())
    }

    #[test]
    fn import_drops_legacy_lora_neighbors_and_rebinds_quic_peers() -> Result<()> {
        let iface = InterfaceId::new("quic0")?;
        let opts = ImportOptions::default();

        let home_id = [0x11; 16];
        let radio_only_id = [0x22; 16];
        let renamed_radio_id = [0x33; 16];
        let gateway_id = [0x44; 16];
        let enrollee_id = [0x55; 16];
        let inbound_id = [0x66; 16];

        let mut payload = sample_payload(0);
        payload.network = None;
        payload.net_revoked = None;
        payload.peers = Some(vec![
            // Inviter on a non-default QUIC interface, plus a duplicate inbound
            // row for the same peer on another QUIC interface.
            PeerBackup {
                iface: "wan".into(),
                node_id: home_id,
                name: crate::config::hex(&home_id),
                addr: None,
                dial: false,
                inviter: false,
            },
            PeerBackup {
                iface: "lan".into(),
                node_id: home_id,
                name: "home".into(),
                addr: Some("home.example.com:7001".into()),
                dial: true,
                inviter: true,
            },
            // Legacy BLE radio neighbor sharing `home_id`.
            PeerBackup {
                iface: "rnode-903d-ble".into(),
                node_id: home_id,
                name: format!("rnode-903d-ble-{}", crate::config::hex(&home_id)),
                addr: None,
                dial: false,
                inviter: false,
            },
            // Legacy USB radio-only neighbor.
            PeerBackup {
                iface: "wisblock-rak4631-usb".into(),
                node_id: radio_only_id,
                name: format!(
                    "wisblock-rak4631-usb-{}",
                    crate::config::hex(&radio_only_id)
                ),
                addr: None,
                dial: false,
                inviter: false,
            },
            // Legacy radio neighbor whose interface was renamed before export.
            PeerBackup {
                iface: "radio-new".into(),
                node_id: renamed_radio_id,
                name: format!("radio-old-{}", crate::config::hex(&renamed_radio_id)),
                addr: None,
                dial: false,
                inviter: false,
            },
            // Chosen gateway on `lan` alongside an inbound row on `quic0`:
            // coalescing onto `quic0` must keep the dialed gateway row.
            PeerBackup {
                iface: "quic0".into(),
                node_id: gateway_id,
                name: crate::config::hex(&gateway_id),
                addr: None,
                dial: false,
                inviter: false,
            },
            PeerBackup {
                iface: "lan".into(),
                node_id: gateway_id,
                name: "gateway-44444444".into(),
                addr: Some("gw.example.com:7002".into()),
                dial: true,
                inviter: false,
            },
            // Enrollee accepted on `lan` (no listen addr) and inbound QUIC peer.
            PeerBackup {
                iface: "lan".into(),
                node_id: enrollee_id,
                name: "bob-phone".into(),
                addr: None,
                dial: false,
                inviter: false,
            },
            PeerBackup {
                iface: "wan".into(),
                node_id: inbound_id,
                name: crate::config::hex(&inbound_id),
                addr: None,
                dial: false,
                inviter: false,
            },
        ]);

        let valid = validate_payload(payload, &iface, &opts)?;
        assert!(valid.peers.iter().all(|p| p.link.iface == iface));

        let by_id: BTreeMap<[u8; 16], &PeerRow> =
            valid.peers.iter().map(|p| (p.link.peer.0, p)).collect();
        assert_eq!(by_id.len(), 4);
        assert!(!by_id.contains_key(&radio_only_id));
        assert!(!by_id.contains_key(&renamed_radio_id));

        assert!(by_id[&home_id].inviter);
        assert!(by_id[&home_id].dial);
        assert_eq!(by_id[&home_id].name, "home");

        assert!(by_id[&gateway_id].dial);
        assert!(!by_id[&gateway_id].inviter);
        assert_eq!(
            by_id[&gateway_id].addr.as_ref().map(ToString::to_string),
            Some("gw.example.com:7002".into())
        );

        assert_eq!(by_id[&enrollee_id].name, "bob-phone");
        assert_eq!(by_id[&inbound_id].name, crate::config::hex(&inbound_id));

        // Duplicate raw `(iface, node_id)` entries are still rejected.
        let mut dup = sample_payload(0);
        dup.network = None;
        dup.net_revoked = None;
        dup.peers = Some(vec![
            PeerBackup {
                iface: "quic0".into(),
                node_id: home_id,
                name: "a".into(),
                addr: None,
                dial: false,
                inviter: false,
            },
            PeerBackup {
                iface: "quic0".into(),
                node_id: home_id,
                name: "b".into(),
                addr: None,
                dial: false,
                inviter: false,
            },
        ]);
        assert!(validate_payload(dup, &iface, &opts).is_err());
        Ok(())
    }

    #[test]
    fn stopped_export_refuses_unconfigured_quic_peers_and_drops_orphaned_radio_neighbors()
    -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("src");
        crate::daemon::create_data_dir(&src)?;
        let _key = NodeKey::load_or_create(&src.join("node.key"))?;
        fs::write(
            src.join("node.conf"),
            format!("version {CONFIG_VERSION}\nname phone\ninterface quic0 quic [::]:0\n"),
        )?;

        let home_id = [0x10; 16];
        let orphan_radio_id = [0x20; 16];
        let renamed_quic_id = [0x30; 16];
        {
            let mut store = Store::open(&src.join("node.db"))?;
            store.step(|t| {
                t.add_peer(&PeerRow {
                    link: LinkId::new(InterfaceId::new("quic0")?, PeerId(home_id)),
                    name: "home".into(),
                    addr: Some("home.example.com:7001".parse()?),
                    dial: true,
                    inviter: true,
                })?;
                // Orphaned radio-neighbor row whose LoRa line was removed from node.conf.
                t.add_peer(&PeerRow {
                    link: LinkId::new(InterfaceId::new("rnode-903d-ble")?, PeerId(orphan_radio_id)),
                    name: format!("rnode-903d-ble-{}", crate::config::hex(&orphan_radio_id)),
                    addr: None,
                    dial: false,
                    inviter: false,
                })?;
                Ok(())
            })?;
        }

        // Orphaned radio-neighbor row alone is cleanly omitted on stopped export.
        let bak = tmp.path().join("ok.tycus");
        let code = generate_recovery_code();
        export_dir(&src, None, &bak, &code, fast_kdf())?;
        let payload = read_backup_file(&bak, &code)?;
        let peers = payload.peers.as_deref().unwrap_or(&[]);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].node_id, home_id);

        // Adding a non-radio peer on an unconfigured interface (`lan`) must fail
        // stopped export rather than silently dropping enrolled QUIC peers.
        {
            let mut store = Store::open(&src.join("node.db"))?;
            store.step(|t| {
                t.add_peer(&PeerRow {
                    link: LinkId::new(InterfaceId::new("lan")?, PeerId(renamed_quic_id)),
                    name: "bob".into(),
                    addr: None,
                    dial: false,
                    inviter: false,
                })
            })?;
        }
        let err =
            export_dir(&src, None, &tmp.path().join("bad.tycus"), &code, fast_kdf()).unwrap_err();
        assert!(
            format!("{err:#}").contains("lan: 1 enrolled peers"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn is_radio_neighbor_boundary_cases() {
        let id = [0xab; 16];
        let hex_id = crate::config::hex(&id);
        let other_hex = crate::config::hex(&[0xcd; 16]);
        let base = |name: String| PeerBackup {
            iface: "rnode0".into(),
            node_id: id,
            name,
            addr: None,
            dial: false,
            inviter: false,
        };

        // Valid radio-neighbor shapes (including 32-char max InterfaceId prefix).
        assert!(is_radio_neighbor(&base(format!("rnode-903d-ble-{hex_id}"))));
        assert!(is_radio_neighbor(&base(format!(
            "{}-{hex_id}",
            "a".repeat(32)
        ))));

        // Invalid prefix (leading digit / 33 chars / empty) or wrong peer suffix.
        assert!(!is_radio_neighbor(&base(format!("0bad-{hex_id}"))));
        assert!(!is_radio_neighbor(&base(format!(
            "{}-{hex_id}",
            "a".repeat(33)
        ))));
        assert!(!is_radio_neighbor(&base(format!("-{hex_id}"))));
        assert!(!is_radio_neighbor(&base(hex_id.clone())));
        assert!(!is_radio_neighbor(&base(format!("rnode0-{other_hex}"))));

        // Any QUIC-only attribute (`inviter`, `dial`, or `addr`) disqualifies it.
        let mut with_inviter = base(format!("rnode0-{hex_id}"));
        with_inviter.inviter = true;
        assert!(!is_radio_neighbor(&with_inviter));

        let mut with_dial = base(format!("rnode0-{hex_id}"));
        with_dial.dial = true;
        assert!(!is_radio_neighbor(&with_dial));

        let mut with_addr = base(format!("rnode0-{hex_id}"));
        with_addr.addr = Some("127.0.0.1:7001".into());
        assert!(!is_radio_neighbor(&with_addr));
    }

    #[test]
    fn coalescing_tie_breakers_both_orderings_and_custom_primary_iface() -> Result<()> {
        let lan = InterfaceId::new("lan")?;
        let opts = ImportOptions {
            primary_iface: "lan".into(),
            ..ImportOptions::default()
        };

        let p_named = [0x71; 16];
        let p_dial = [0x72; 16];
        let p_inv = [0x73; 16];

        // Run both forward and reversed peer orderings to exercise both the
        // replace-existing (`>`) and keep-existing (`<=`) coalescing branches.
        let base_peers = vec![
            // Enrollee with human name on `wan` vs bare 32-char hex inbound on `lan`
            // (matching `primary_iface`): named row must win in either order.
            PeerBackup {
                iface: "lan".into(),
                node_id: p_named,
                name: crate::config::hex(&p_named),
                addr: None,
                dial: false,
                inviter: false,
            },
            PeerBackup {
                iface: "wan".into(),
                node_id: p_named,
                name: "bob-phone".into(),
                addr: None,
                dial: false,
                inviter: false,
            },
            // Dialable gateway (`dial && addr.is_some()`) beats passive `(dial: false, addr: Some)`.
            PeerBackup {
                iface: "wan".into(),
                node_id: p_dial,
                name: crate::config::hex(&p_dial),
                addr: Some("passive.example.com:7002".into()),
                dial: false,
                inviter: false,
            },
            PeerBackup {
                iface: "dmz".into(),
                node_id: p_dial,
                name: "gateway-72727272".into(),
                addr: Some("gw.example.com:7002".into()),
                dial: true,
                inviter: false,
            },
            // Inviter wins even when listed first (keep-existing branch in forward run).
            PeerBackup {
                iface: "wan".into(),
                node_id: p_inv,
                name: "home".into(),
                addr: Some("home.example.com:7001".into()),
                dial: true,
                inviter: true,
            },
            PeerBackup {
                iface: "lan".into(),
                node_id: p_inv,
                name: crate::config::hex(&p_inv),
                addr: None,
                dial: false,
                inviter: false,
            },
        ];

        for reverse in [false, true] {
            let mut ps = base_peers.clone();
            if reverse {
                ps.reverse();
            }
            let mut payload = sample_payload(0);
            payload.network = None;
            payload.net_revoked = None;
            payload.peers = Some(ps);

            let valid = validate_payload(payload, &lan, &opts)?;
            assert!(valid.conf_text.contains("interface lan quic "));
            assert!(valid.peers.iter().all(|p| p.link.iface == lan));

            let by_id: BTreeMap<[u8; 16], &PeerRow> =
                valid.peers.iter().map(|p| (p.link.peer.0, p)).collect();
            assert_eq!(by_id[&p_named].name, "bob-phone");
            assert_eq!(by_id[&p_dial].name, "gateway-72727272");
            assert!(by_id[&p_dial].dial && by_id[&p_dial].addr.is_some());
            assert!(by_id[&p_inv].inviter && by_id[&p_inv].name == "home");
        }
        Ok(())
    }

    #[test]
    fn validate_payload_bounds_and_merges_peers() -> Result<()> {
        let lan = InterfaceId::new("lan")?;
        let opts = ImportOptions {
            primary_iface: "lan".into(),
            ..ImportOptions::default()
        };
        let make_payload = |peers: Vec<PeerBackup>| {
            let mut p = sample_payload(0);
            p.network = None;
            p.net_revoked = None;
            p.peers = Some(peers);
            p
        };
        let peer = |node_id, name: &str, addr: Option<&str>, dial, inviter| PeerBackup {
            iface: "lan".into(),
            node_id,
            name: name.into(),
            addr: addr.map(str::to_owned),
            dial,
            inviter,
        };

        // This node's own id is no peer.
        let self_id = NodeKey::from_secret_ref(&make_payload(vec![]).node_seed).node_id();
        let own = peer(self_id, "me", Some("127.0.0.1:7001"), true, false);
        assert!(validate_payload(make_payload(vec![own]), &lan, &opts).is_err());

        // What enrollment stores is restored as it is. An app listens on
        // `[::]:0` and sends that as its address, so its inviter holds it;
        // an issuer on an ephemeral port is dialed at port 0.
        let honest = validate_payload(
            make_payload(vec![
                peer([0x11; 16], "phone", Some("[::]:0"), false, false),
                peer([0x12; 16], "issuer", Some("192.0.2.7:0"), true, true),
            ]),
            &lan,
            &opts,
        )?;
        assert_eq!(honest.peers.len(), 2);
        assert_eq!(honest.peers[0].addr, Some("[::]:0".parse()?));
        assert!(honest.peers[1].dial && honest.peers[1].inviter);

        // The rows of one peer on several interfaces merge: inviter, a
        // dialable address and a human name each survive from whichever
        // row had it.
        let merged_id = [0x33; 16];
        let mut on_wan = peer(
            merged_id,
            &crate::config::hex(&merged_id),
            None,
            false,
            true,
        );
        on_wan.iface = "wan".into();
        let mut on_dmz = peer(
            merged_id,
            "home-gateway",
            Some("gw.example.com:7001"),
            true,
            false,
        );
        on_dmz.iface = "dmz".into();
        let valid = validate_payload(make_payload(vec![on_wan, on_dmz]), &lan, &opts)?;
        assert_eq!(valid.peers.len(), 1);
        assert!(valid.peers[0].inviter && valid.peers[0].dial);
        assert!(valid.peers[0].addr.is_some());
        assert_eq!(valid.peers[0].name, "home-gateway");

        // One more dialed peer, and one more peer, than the caps.
        let many = |n: usize, dial: bool| -> Vec<PeerBackup> {
            (0..=n as u32)
                .map(|i| {
                    let mut id = [0xAA; 16];
                    id[..4].copy_from_slice(&i.to_be_bytes());
                    peer(id, "p", dial.then_some("192.0.2.1:7000"), dial, false)
                })
                .collect()
        };
        let over = many(MAX_BACKUP_DIAL_PEERS, true);
        assert!(validate_payload(make_payload(over), &lan, &opts).is_err());
        let over = many(MAX_BACKUP_PEERS, false);
        assert!(validate_payload(make_payload(over), &lan, &opts).is_err());
        let at_cap = many(MAX_BACKUP_DIAL_PEERS - 1, true);
        assert!(validate_payload(make_payload(at_cap), &lan, &opts).is_ok());

        // A peer the backup's own revocations name is dropped.
        let issuer = NodeKey::generate();
        let rev_id = NodeId(NodeKey::generate().node_id());
        let signed_rev = NetRevocation::issue(&crate::crypto::KeySigner(&issuer), rev_id);
        let revoked = peer(rev_id.0, "revoked", Some("192.0.2.9:7000"), true, false);
        let mut with_revoked = make_payload(vec![revoked]);
        with_revoked.node_seed = issuer.seed();
        with_revoked.network = Some(NetworkBackup {
            origination: issuer.public(),
            chain: vec![],
        });
        with_revoked.net_revoked = Some(vec![signed_rev.encode()]);
        assert!(
            validate_payload(with_revoked, &lan, &opts)?
                .peers
                .is_empty()
        );
        Ok(())
    }

    /// An unexpected response is printed into an error (`unexpected {r:?}`
    /// in app.rs): a node snapshot, which holds the radio medium keys, must
    /// not be.
    #[test]
    fn a_node_snapshot_response_is_redacted_in_debug() {
        let r = crate::app::Response::NodeSnapshot(crate::app::SecretBytes::new(vec![0xAB; 4]));
        assert_eq!(format!("{r:?}"), "NodeSnapshot([REDACTED; 4 bytes])");
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_file_rejects_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe.tycus");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let err = read_bounded_file(&fifo, MAX_ENCRYPTED_BYTES).unwrap_err();
        assert!(
            format!("{err:#}").contains("regular file"),
            "expected non-regular-file rejection, got {err:#}"
        );
    }
}
