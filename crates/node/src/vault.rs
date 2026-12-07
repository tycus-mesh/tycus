//! Local vault, key hierarchy, `vault.meta` envelope, brute-force backoff /
//! opt-in wipe, SQLCipher keying helpers, and crash-safe encrypted directory
//! initialization (spec/vault.md).

use std::ffi::c_int;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use identity::NodeKey;
use minicbor::{Decoder, Encoder};
use rand::RngCore as _;
use rusqlite::{Connection, ffi, params};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize as _, Zeroizing};

#[path = "vault_media.rs"]
pub mod media;

/// Best-effort OS process hardening against core dumps and same-UID memory
/// inspection (spec/vault.md §7): sets `RLIMIT_CORE = 0` on Unix and
/// `PR_SET_DUMPABLE = 0` on Linux. Never fails startup if restricted by an OS
/// sandbox or container policy.
pub fn harden_process() {
    #[cfg(unix)]
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// 8-byte ASCII magic prefix for `vault.meta` (spec/vault.md §3).
pub const VAULT_MAGIC: &[u8; 8] = b"TYCUSVLT";
/// Unsupported legacy development `vault.meta` version (explicitly refused).
pub const VAULT_VERSION_V1: u8 = 0x01;
/// Supported `vault.meta` format version.
pub const VAULT_VERSION: u8 = 0x02;
/// Reserved header flags byte (must be 0x00).
pub const VAULT_FLAGS: u8 = 0x00;
/// Fixed header length in `vault.meta`.
pub const VAULT_HEADER_LEN: usize = 10;
/// Maximum allowed `vault.meta` file size (64 KiB, spec/vault.md §3).
pub const MAX_VAULT_META_BYTES: usize = 65_536;
/// Maximum allowed opaque `os_blob` byte length in Device/Biometric slots (spec/vault.md §3).
pub const MAX_OS_BLOB_BYTES: usize = 256;
/// Cipher suite identifier v1: HKDF-SHA256 + ChaCha20-Poly1305 + SQLCipher 4.
pub const CIPHER_SUITE_V1: u8 = 0x01;

/// Slot type discriminators (spec/vault.md §3).
pub const SLOT_DEVICE: u8 = 1;
pub const SLOT_PASSCODE: u8 = 2;
pub const SLOT_BIOMETRIC: u8 = 3;

/// KDF identifier: Argon2id v0x13 (spec/vault.md §3).
pub const KDF_ARGON2ID: u8 = 1;

/// Passcode length bounds when setting a new passcode (UTF-8 bytes, spec/vault.md §3).
pub const MIN_PASSCODE_LEN: usize = 6;
pub const MAX_PASSCODE_LEN: usize = 1024;

/// Allowed bounds for `lock_policy.wipe_after_failures` (spec/vault.md §3, §5).
pub const MIN_WIPE_AFTER_FAILURES: u8 = 3;
pub const MAX_WIPE_AFTER_FAILURES: u8 = 100;
pub const DEFAULT_WIPE_AFTER_FAILURES: u8 = 10;

/// Minimum, default, and maximum auto-lock timeouts (spec/vault.md §3).
pub const MIN_TIMEOUT_S: u32 = 60;
pub const DEFAULT_TIMEOUT_S: u32 = 300;
pub const MAX_TIMEOUT_S: u32 = 86_400;

/// Maximum exponential backoff delay (15 minutes, spec/vault.md §5).
pub const MAX_BACKOFF_SECS: i64 = 900;

/// Default Argon2id parameters for Passcode slots (spec/vault.md §3).
pub const DEFAULT_M_COST_KIB: u32 = 65_536;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u8 = 1;

/// Allowed Argon2id bounds on unlock/decode (spec/vault.md §3, matching spec/backup.md §2).
pub const MIN_M_COST_KIB: u32 = 16_384;
pub const MAX_M_COST_KIB: u32 = 262_144;
pub const MIN_T_COST: u32 = 2;
pub const MAX_T_COST: u32 = 16;
pub const MIN_P_COST: u8 = 1;
pub const MAX_P_COST: u8 = 4;

/// Filenames inside `<data_dir>` and `<root>`.
pub const VAULT_META_FILE: &str = "vault.meta";
/// Name prefix of the temporary file an atomic `vault.meta` write renames
/// into place. One left by an interrupted write is a complete metadata file.
pub const VAULT_META_TMP_PREFIX: &str = ".vault.meta.tmp.";
pub const VAULT_BACKOFF_FILE: &str = "vault.backoff";
pub const VAULT_MIGRATING_FILE: &str = ".vault_migrating";
pub const FILE_KEY_STORE_DIR: &str = ".keys";

/// Encrypted SQLCipher database page size (spec/vault.md §4.2).
pub const ENCRYPTED_PAGE_SIZE: i64 = 4096;

/// HKDF-SHA256 domain separation info strings (spec/vault.md §2).
const INFO_IDENTITY: &[u8] = b"tycus-vault-v1/identity";
const INFO_NODE_DB: &[u8] = b"tycus-vault-v1/node-db";
const INFO_CHAT_DB: &[u8] = b"tycus-vault-v1/chat-db";
const INFO_MEDIA: &[u8] = b"tycus-vault-v1/media";
const INFO_CHECK: &[u8] = b"tycus-vault-v1/check";

/// Maximum allowed `vault.backoff` file size (256 bytes).
const MAX_VAULT_BACKOFF_BYTES: usize = 256;

/// Constant-time 32-byte equality check (via `subtle`).
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Constant-time 16-byte equality check (via `subtle`).
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    bool::from(a.ct_eq(b))
}

/// 256-bit local vault master key, zeroized on drop (spec/vault.md §2).
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    /// Generate a uniformly random 256-bit master key.
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(bytes.as_mut());
        Self(bytes)
    }

    /// Construct from raw bytes, zeroizing this function's copy before return.
    /// Prefer [`Self::from_slice`] when avoiding intermediate stack copies.
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let out = Zeroizing::new(bytes);
        bytes.zeroize();
        Self(out)
    }

    /// Construct directly from a 32-byte slice without an unzeroized stack copy.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        ensure!(
            slice.len() == 32,
            "master key must be 32 bytes (got {})",
            slice.len()
        );
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(slice);
        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive all domain-separated storage keys via HKDF-SHA256 (`salt = vault_id`, spec/vault.md §2).
    pub fn derive(&self, vault_id: [u8; 16]) -> VaultKeys {
        let hk = Hkdf::<Sha256>::new(Some(&vault_id), self.0.as_ref());
        let expand = |info: &[u8]| -> Zeroizing<[u8; 32]> {
            let mut okm = Zeroizing::new([0u8; 32]);
            hk.expand(info, okm.as_mut())
                .expect("32-byte HKDF-SHA256 expand never fails");
            okm
        };
        let check = expand(INFO_CHECK);
        VaultKeys {
            vault_id,
            identity: expand(INFO_IDENTITY),
            node_db: expand(INFO_NODE_DB),
            chat_db: expand(INFO_CHAT_DB),
            media: expand(INFO_MEDIA),
            key_check: *check,
        }
    }
}

/// Domain-separated subkeys derived from [`MasterKey`] (spec/vault.md §2).
#[derive(Clone)]
pub struct VaultKeys {
    pub vault_id: [u8; 16],
    pub identity: Zeroizing<[u8; 32]>,
    pub node_db: Zeroizing<[u8; 32]>,
    pub chat_db: Zeroizing<[u8; 32]>,
    pub media: Zeroizing<[u8; 32]>,
    pub key_check: [u8; 32],
}

impl std::fmt::Debug for VaultKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKeys")
            .field("vault_id", &HEXLOWER.encode(&self.vault_id))
            .finish_non_exhaustive()
    }
}

/// Argon2id parameters stored in a `Passcode` slot (spec/vault.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultKdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u8,
}

impl Default for VaultKdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }
}

impl VaultKdfParams {
    /// Lower-memory profile for fast unit tests (still within spec bounds).
    pub fn low_mem() -> Self {
        Self {
            m_cost_kib: MIN_M_COST_KIB,
            t_cost: MIN_T_COST,
            p_cost: MIN_P_COST,
        }
    }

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

/// Configured passcode UX kind stored in `lock_policy` (spec/vault.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PasscodeKind {
    None = 0,
    Pin = 1,
    Passphrase = 2,
}

impl PasscodeKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Pin),
            2 => Ok(Self::Passphrase),
            _ => bail!("unknown passcode_kind {v}"),
        }
    }
}

/// Non-secret lock policy stored in `vault.meta` (spec/vault.md §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockPolicy {
    /// Auto-lock delay in seconds after leaving foreground (minimum 60 s).
    pub timeout_s: u32,
    pub hide_in_switcher: bool,
    pub passcode_kind: PasscodeKind,
    /// Optional consecutive failed passcode threshold (`3..=100`, default `None`).
    pub wipe_after_failures: Option<u8>,
}

impl LockPolicy {
    pub fn device_only() -> Self {
        Self {
            timeout_s: DEFAULT_TIMEOUT_S,
            hide_in_switcher: false,
            passcode_kind: PasscodeKind::None,
            wipe_after_failures: None,
        }
    }

    pub fn with_passcode(kind: PasscodeKind) -> Self {
        Self {
            timeout_s: DEFAULT_TIMEOUT_S,
            hide_in_switcher: true,
            passcode_kind: kind,
            wipe_after_failures: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            (MIN_TIMEOUT_S..=MAX_TIMEOUT_S).contains(&self.timeout_s),
            "auto-lock timeout_s {} outside {MIN_TIMEOUT_S}..={MAX_TIMEOUT_S}",
            self.timeout_s
        );
        if let Some(n) = self.wipe_after_failures {
            ensure!(
                (MIN_WIPE_AFTER_FAILURES..=MAX_WIPE_AFTER_FAILURES).contains(&n),
                "wipe_after_failures {n} outside {MIN_WIPE_AFTER_FAILURES}..={MAX_WIPE_AFTER_FAILURES}"
            );
        }
        Ok(())
    }
}

/// Wrapped `MasterKey` slot in `vault.meta` (spec/vault.md §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    Device {
        key_alias: String,
        os_blob: Vec<u8>,
        nonce: [u8; 12],
        wrapped_mk: [u8; 48],
    },
    Passcode {
        kdf: u8,
        kdf_params: VaultKdfParams,
        salt: [u8; 16],
        nonce: [u8; 12],
        wrapped_mk: [u8; 48],
    },
    Biometric {
        key_alias: String,
        os_blob: Vec<u8>,
        nonce: [u8; 12],
        wrapped_mk: [u8; 48],
    },
}

/// Parsed `vault.meta` envelope (spec/vault.md §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultMeta {
    pub vault_id: [u8; 16],
    pub cipher_suite: u8,
    pub lock_policy: LockPolicy,
    pub slots: Vec<Slot>,
    pub key_check: [u8; 32],
}

/// Generate a uniformly random 16-byte `vault_id`.
pub fn generate_vault_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    id
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Generate a fresh create-only OS key alias with a random 16-hex suffix:
/// `tycus.vault.<32 hex vault_id>.<kind>.<16 random hex>`.
pub fn generate_key_alias(vault_id: &[u8; 16], kind: &str) -> String {
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    format!(
        "tycus.vault.{}.{kind}.{}",
        HEXLOWER.encode(vault_id),
        HEXLOWER.encode(&suffix)
    )
}

/// Generate a fresh `Device` slot alias (`tycus.vault.<32 hex>.device.<16 hex>`).
pub fn device_alias(vault_id: &[u8; 16]) -> String {
    generate_key_alias(vault_id, "device")
}

/// Generate a fresh `Biometric` slot alias (`tycus.vault.<32 hex>.bio.<16 hex>`).
pub fn biometric_alias(vault_id: &[u8; 16]) -> String {
    generate_key_alias(vault_id, "bio")
}

/// Validate strict `key_alias` syntax for `vault_id` and expected kind (`"device"` or `"bio"`).
pub fn validate_key_alias(alias: &str, vault_id: &[u8; 16], kind: &str) -> Result<()> {
    ensure!(
        kind == "device" || kind == "bio",
        "invalid vault key alias kind {kind:?}"
    );
    let prefix = format!("tycus.vault.{}.{kind}.", HEXLOWER.encode(vault_id));
    let Some(suffix) = alias.strip_prefix(&prefix) else {
        bail!("invalid vault key_alias {alias:?} (expected prefix {prefix:?})");
    };
    ensure!(
        is_lower_hex(suffix, 16),
        "invalid vault key_alias suffix in {alias:?} (expected 16 lowercase hex chars)"
    );
    Ok(())
}

/// Validate strict `key_alias` syntax for any `vault_id`:
/// `tycus.vault.<32 lowercase hex>.(device|bio).<16 lowercase hex>`.
pub fn validate_any_key_alias(alias: &str) -> Result<()> {
    let Some(rest) = alias.strip_prefix("tycus.vault.") else {
        bail!("invalid vault key_alias {alias:?}");
    };
    let mut parts = rest.split('.');
    let (Some(vid), Some(kind), Some(suffix), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("invalid vault key_alias {alias:?}");
    };
    ensure!(
        is_lower_hex(vid, 32) && (kind == "device" || kind == "bio") && is_lower_hex(suffix, 16),
        "invalid vault key_alias {alias:?}"
    );
    Ok(())
}

/// Validate a new user passcode (spec/vault.md §3).
pub fn validate_new_passcode(passcode: &str, kind: PasscodeKind) -> Result<()> {
    ensure!(
        kind != PasscodeKind::None,
        "passcode kind must be Pin or Passphrase"
    );
    let byte_len = passcode.len();
    let char_len = passcode.chars().count();
    ensure!(
        char_len >= MIN_PASSCODE_LEN && byte_len <= MAX_PASSCODE_LEN,
        "passcode must be at least {MIN_PASSCODE_LEN} characters and at most {MAX_PASSCODE_LEN} bytes"
    );
    if kind == PasscodeKind::Pin {
        ensure!(
            passcode.bytes().all(|b| b.is_ascii_digit()),
            "PIN must contain only ASCII digits"
        );
    }
    Ok(())
}

/// 10-byte `vault.meta` header (`TYCUSVLT || 0x02 || 0x00`).
pub fn vault_header() -> [u8; VAULT_HEADER_LEN] {
    let mut h = [0u8; VAULT_HEADER_LEN];
    h[0..8].copy_from_slice(VAULT_MAGIC);
    h[8] = VAULT_VERSION;
    h[9] = VAULT_FLAGS;
    h
}

/// AAD for `Device` (type 1) and `Biometric` (type 3) slots (spec/vault.md §3):
/// `header[0..10] || vault_id(16 B) || slot_type(1 B) || key_alias_utf8 || os_blob`.
pub fn os_slot_aad(vault_id: &[u8; 16], slot_type: u8, key_alias: &str, os_blob: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(VAULT_HEADER_LEN + 16 + 1 + key_alias.len() + os_blob.len());
    aad.extend_from_slice(&vault_header());
    aad.extend_from_slice(vault_id);
    aad.push(slot_type);
    aad.extend_from_slice(key_alias.as_bytes());
    aad.extend_from_slice(os_blob);
    aad
}

/// AAD for `Passcode` slot (spec/vault.md §3).
pub fn passcode_slot_aad(
    vault_id: &[u8; 16],
    kdf: u8,
    params: VaultKdfParams,
    salt: &[u8; 16],
) -> [u8; 53] {
    let mut aad = [0u8; 53];
    aad[0..10].copy_from_slice(&vault_header());
    aad[10..26].copy_from_slice(vault_id);
    aad[26] = SLOT_PASSCODE;
    aad[27] = kdf;
    aad[28..32].copy_from_slice(&params.m_cost_kib.to_be_bytes());
    aad[32..36].copy_from_slice(&params.t_cost.to_be_bytes());
    aad[36] = params.p_cost;
    aad[37..53].copy_from_slice(salt);
    aad
}

fn derive_passcode_kek(
    passcode: &str,
    salt: &[u8; 16],
    kdf: VaultKdfParams,
) -> Result<Zeroizing<[u8; 32]>> {
    kdf.validate()?;
    ensure!(!passcode.is_empty(), "passcode must not be empty");
    ensure!(
        passcode.len() <= MAX_PASSCODE_LEN,
        "passcode exceeds {MAX_PASSCODE_LEN} bytes"
    );
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, u32::from(kdf.p_cost), Some(32))
        .map_err(|e| anyhow!("invalid Argon2id parameters: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passcode.as_bytes(), salt, kek.as_mut())
        .map_err(|e| anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(kek)
}

/// Encrypt `mk` under a 32-byte KEK with ChaCha20-Poly1305 and a fresh random 12-byte nonce.
pub fn wrap_mk_with_kek(
    mk: &MasterKey,
    kek: &[u8; 32],
    aad: &[u8],
) -> Result<([u8; 12], [u8; 48])> {
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(kek.into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: mk.as_bytes().as_slice(),
                aad,
            },
        )
        .map_err(|_| anyhow!("wrapping master key failed"))?;
    let wrapped: [u8; 48] = ct
        .try_into()
        .map_err(|_| anyhow!("unexpected wrapped master key length"))?;
    Ok((nonce, wrapped))
}

/// Decrypt `wrapped_mk` under a 32-byte KEK with ChaCha20-Poly1305.
pub fn unwrap_mk_with_kek(
    nonce: &[u8; 12],
    wrapped_mk: &[u8; 48],
    kek: &[u8; 32],
    aad: &[u8],
) -> Result<MasterKey> {
    let cipher = ChaCha20Poly1305::new(kek.into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: wrapped_mk.as_slice(),
                    aad,
                },
            )
            .map_err(|_| anyhow!("unwrapping master key failed (wrong key or tampered)"))?,
    );
    ensure!(pt.len() == 32, "unwrapped master key must be 32 bytes");
    MasterKey::from_slice(&pt)
}

/// The `Passcode` slot rejected the passcode (AEAD authentication failure).
/// The only unlock error that counts as a failed attempt (spec/vault.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongPasscode;

impl std::fmt::Display for WrongPasscode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("incorrect passcode")
    }
}

impl std::error::Error for WrongPasscode {}

/// Build a `Passcode` slot wrapping `mk` for `vault_id`.
pub fn wrap_passcode_slot(
    vault_id: &[u8; 16],
    mk: &MasterKey,
    passcode: &str,
    kind: PasscodeKind,
    kdf_params: VaultKdfParams,
) -> Result<Slot> {
    kdf_params.validate()?;
    validate_new_passcode(passcode, kind)?;
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let kek = derive_passcode_kek(passcode, &salt, kdf_params)?;
    let aad = passcode_slot_aad(vault_id, KDF_ARGON2ID, kdf_params, &salt);
    let (nonce, wrapped_mk) = wrap_mk_with_kek(mk, &kek, &aad)?;
    // Verify round-trip unwrap once before returning (defense-in-depth).
    let check_mk = unwrap_mk_with_kek(&nonce, &wrapped_mk, &kek, &aad)?;
    ensure!(
        ct_eq_32(check_mk.as_bytes(), mk.as_bytes()),
        "passcode slot self-unwrap mismatch"
    );
    Ok(Slot::Passcode {
        kdf: KDF_ARGON2ID,
        kdf_params,
        salt,
        nonce,
        wrapped_mk,
    })
}

/// Wrap `mk` into a unified OS `Device` (`SLOT_DEVICE`) or `Biometric`
/// (`SLOT_BIOMETRIC`) slot using a 32-byte OS wrapping key `kek`, and verify
/// round-trip unwrap once before returning (spec/vault.md §3).
pub fn wrap_os_slot(
    vault_id: &[u8; 16],
    mk: &MasterKey,
    slot_type: u8,
    key_alias: String,
    os_blob: Vec<u8>,
    kek: &[u8; 32],
) -> Result<Slot> {
    let kind = match slot_type {
        SLOT_DEVICE => "device",
        SLOT_BIOMETRIC => "bio",
        other => bail!("unsupported OS slot_type {other}"),
    };
    validate_key_alias(&key_alias, vault_id, kind)?;
    ensure!(
        os_blob.len() <= MAX_OS_BLOB_BYTES,
        "os_blob length {} exceeds maximum {MAX_OS_BLOB_BYTES}",
        os_blob.len()
    );
    let aad = os_slot_aad(vault_id, slot_type, &key_alias, &os_blob);
    let (nonce, wrapped_mk) = wrap_mk_with_kek(mk, kek, &aad)?;
    // Verify the newly wrapped slot unwraps back to `mk` before any commit.
    let unwrapped = unwrap_mk_with_kek(&nonce, &wrapped_mk, kek, &aad)?;
    ensure!(
        ct_eq_32(unwrapped.as_bytes(), mk.as_bytes()),
        "wrapped OS slot failed self-unwrap verification"
    );
    match slot_type {
        SLOT_DEVICE => Ok(Slot::Device {
            key_alias,
            os_blob,
            nonce,
            wrapped_mk,
        }),
        SLOT_BIOMETRIC => Ok(Slot::Biometric {
            key_alias,
            os_blob,
            nonce,
            wrapped_mk,
        }),
        _ => unreachable!(),
    }
}

impl VaultMeta {
    /// Build a new `VaultMeta` from `vault_id`, `mk`, `lock_policy`, and validated `slots`.
    pub fn new(
        vault_id: [u8; 16],
        mk: &MasterKey,
        lock_policy: LockPolicy,
        slots: Vec<Slot>,
    ) -> Result<Self> {
        let keys = mk.derive(vault_id);
        let meta = Self {
            vault_id,
            cipher_suite: CIPHER_SUITE_V1,
            lock_policy,
            slots,
            key_check: keys.key_check,
        };
        meta.validate()?;
        Ok(meta)
    }

    pub fn has_device_slot(&self) -> bool {
        self.slots.iter().any(|s| matches!(s, Slot::Device { .. }))
    }

    pub fn has_passcode_slot(&self) -> bool {
        self.slots
            .iter()
            .any(|s| matches!(s, Slot::Passcode { .. }))
    }

    pub fn has_biometric_slot(&self) -> bool {
        self.slots
            .iter()
            .any(|s| matches!(s, Slot::Biometric { .. }))
    }

    pub fn device_slot(&self) -> Option<&Slot> {
        self.slots.iter().find(|s| matches!(s, Slot::Device { .. }))
    }

    pub fn passcode_slot(&self) -> Option<&Slot> {
        self.slots
            .iter()
            .find(|s| matches!(s, Slot::Passcode { .. }))
    }

    pub fn biometric_slot(&self) -> Option<&Slot> {
        self.slots
            .iter()
            .find(|s| matches!(s, Slot::Biometric { .. }))
    }

    /// Return all OS/file `key_alias` strings referenced by `Device` or `Biometric` slots.
    pub fn os_slot_aliases(&self) -> Vec<String> {
        self.slots
            .iter()
            .filter_map(|s| match s {
                Slot::Device { key_alias, .. } | Slot::Biometric { key_alias, .. } => {
                    Some(key_alias.clone())
                }
                Slot::Passcode { .. } => None,
            })
            .collect()
    }

    /// Enforce every `vault.meta` invariant from spec/vault.md §3.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.cipher_suite == CIPHER_SUITE_V1,
            "unsupported vault cipher_suite {}",
            self.cipher_suite
        );
        self.lock_policy.validate()?;
        ensure!(!self.slots.is_empty(), "vault.meta has no key slots");

        let mut device_n = 0usize;
        let mut passcode_n = 0usize;
        let mut biometric_n = 0usize;

        for slot in &self.slots {
            match slot {
                Slot::Device {
                    key_alias, os_blob, ..
                } => {
                    device_n += 1;
                    validate_key_alias(key_alias, &self.vault_id, "device")?;
                    ensure!(
                        os_blob.len() <= MAX_OS_BLOB_BYTES,
                        "device slot os_blob exceeds {MAX_OS_BLOB_BYTES} bytes (got {})",
                        os_blob.len()
                    );
                }
                Slot::Passcode {
                    kdf, kdf_params, ..
                } => {
                    passcode_n += 1;
                    ensure!(*kdf == KDF_ARGON2ID, "unsupported passcode KDF {kdf}");
                    kdf_params.validate()?;
                }
                Slot::Biometric {
                    key_alias, os_blob, ..
                } => {
                    biometric_n += 1;
                    validate_key_alias(key_alias, &self.vault_id, "bio")?;
                    ensure!(
                        os_blob.len() <= MAX_OS_BLOB_BYTES,
                        "biometric slot os_blob exceeds {MAX_OS_BLOB_BYTES} bytes (got {})",
                        os_blob.len()
                    );
                }
            }
        }

        ensure!(device_n <= 1, "at most one Device slot allowed");
        ensure!(passcode_n <= 1, "at most one Passcode slot allowed");
        ensure!(biometric_n <= 1, "at most one Biometric slot allowed");
        ensure!(
            !(device_n > 0 && passcode_n > 0),
            "Device and Passcode slots must never coexist"
        );
        ensure!(
            biometric_n == 0 || passcode_n > 0,
            "Biometric slot requires a Passcode slot"
        );
        if device_n > 0 {
            ensure!(
                self.lock_policy.passcode_kind == PasscodeKind::None,
                "Device-only vault must have passcode_kind = None"
            );
        } else {
            ensure!(
                matches!(
                    self.lock_policy.passcode_kind,
                    PasscodeKind::Pin | PasscodeKind::Passphrase
                ),
                "Passcode vault must have passcode_kind = Pin or Passphrase"
            );
        }
        Ok(())
    }

    /// Verify an unwrapped [`MasterKey`] against `key_check` in constant time and derive [`VaultKeys`].
    pub fn verify_master_key(&self, mk: &MasterKey) -> Result<VaultKeys> {
        let keys = mk.derive(self.vault_id);
        ensure!(
            ct_eq_32(&keys.key_check, &self.key_check),
            "unwrapped master key failed vault key_check verification"
        );
        Ok(keys)
    }

    /// Verify that `self` is valid and matches `keys` (`vault_id` and constant-time `key_check`).
    pub fn verify_keys(&self, keys: &VaultKeys) -> Result<()> {
        self.validate()?;
        ensure!(
            ct_eq_16(&self.vault_id, &keys.vault_id),
            "vault.meta vault_id does not match derived VaultKeys"
        );
        ensure!(
            ct_eq_32(&self.key_check, &keys.key_check),
            "vault.meta key_check does not match derived VaultKeys"
        );
        Ok(())
    }

    /// Unwrap `MasterKey` from the `Passcode` slot and verify `key_check`.
    /// The error is [`WrongPasscode`] only when the slot rejects the passcode;
    /// every other failure is an ordinary error and is not a failed attempt.
    pub fn unwrap_passcode(&self, passcode: &str) -> Result<(MasterKey, VaultKeys)> {
        let Some(Slot::Passcode {
            kdf,
            kdf_params,
            salt,
            nonce,
            wrapped_mk,
        }) = self.passcode_slot()
        else {
            bail!("vault has no Passcode slot");
        };
        ensure!(*kdf == KDF_ARGON2ID, "unsupported passcode KDF {kdf}");
        let kek = derive_passcode_kek(passcode, salt, *kdf_params)?;
        let aad = passcode_slot_aad(&self.vault_id, *kdf, *kdf_params, salt);
        let mk = unwrap_mk_with_kek(nonce, wrapped_mk, &kek, &aad)
            .map_err(|_| anyhow::Error::new(WrongPasscode))?;
        let keys = self.verify_master_key(&mk)?;
        Ok((mk, keys))
    }

    /// Unwrap `MasterKey` from a `Device` (`SLOT_DEVICE`) or `Biometric`
    /// (`SLOT_BIOMETRIC`) slot using its 32-byte OS wrapping key `kek` and verify `key_check`.
    pub fn unwrap_os_slot(&self, slot_type: u8, kek: &[u8; 32]) -> Result<(MasterKey, VaultKeys)> {
        let (key_alias, os_blob, nonce, wrapped_mk) = match slot_type {
            SLOT_DEVICE => match self.device_slot() {
                Some(Slot::Device {
                    key_alias,
                    os_blob,
                    nonce,
                    wrapped_mk,
                }) => (key_alias, os_blob, nonce, wrapped_mk),
                _ => bail!("vault has no Device slot"),
            },
            SLOT_BIOMETRIC => match self.biometric_slot() {
                Some(Slot::Biometric {
                    key_alias,
                    os_blob,
                    nonce,
                    wrapped_mk,
                }) => (key_alias, os_blob, nonce, wrapped_mk),
                _ => bail!("vault has no Biometric slot"),
            },
            other => bail!("unsupported OS slot_type {other}"),
        };
        let aad = os_slot_aad(&self.vault_id, slot_type, key_alias, os_blob);
        let mk = unwrap_mk_with_kek(nonce, wrapped_mk, kek, &aad)?;
        let keys = self.verify_master_key(&mk)?;
        Ok((mk, keys))
    }

    /// Encode `vault.meta` as 10-byte header + deterministic CBOR map (spec/vault.md §3).
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&vault_header());

        let mut e = Encoder::new(&mut out);
        e.map(5)?;
        e.u8(0)?.bytes(&self.vault_id)?;
        e.u8(1)?.u8(self.cipher_suite)?;

        // 2: lock_policy
        let policy_len = if self.lock_policy.wipe_after_failures.is_some() {
            4
        } else {
            3
        };
        e.u8(2)?.map(policy_len)?;
        e.u8(0)?.u32(self.lock_policy.timeout_s)?;
        e.u8(1)?.bool(self.lock_policy.hide_in_switcher)?;
        e.u8(2)?.u8(self.lock_policy.passcode_kind as u8)?;
        if let Some(wipe) = self.lock_policy.wipe_after_failures {
            e.u8(3)?.u8(wipe)?;
        }

        // 3: slots
        e.u8(3)?.array(self.slots.len() as u64)?;
        for slot in &self.slots {
            match slot {
                Slot::Device {
                    key_alias,
                    os_blob,
                    nonce,
                    wrapped_mk,
                } => {
                    e.map(5)?;
                    e.u8(0)?.u8(SLOT_DEVICE)?;
                    e.u8(1)?.str(key_alias)?;
                    e.u8(2)?.bytes(os_blob)?;
                    e.u8(3)?.bytes(nonce)?;
                    e.u8(4)?.bytes(wrapped_mk)?;
                }
                Slot::Passcode {
                    kdf,
                    kdf_params,
                    salt,
                    nonce,
                    wrapped_mk,
                } => {
                    e.map(8)?;
                    e.u8(0)?.u8(SLOT_PASSCODE)?;
                    e.u8(1)?.u8(*kdf)?;
                    e.u8(2)?.u32(kdf_params.m_cost_kib)?;
                    e.u8(3)?.u32(kdf_params.t_cost)?;
                    e.u8(4)?.u8(kdf_params.p_cost)?;
                    e.u8(5)?.bytes(salt)?;
                    e.u8(6)?.bytes(nonce)?;
                    e.u8(7)?.bytes(wrapped_mk)?;
                }
                Slot::Biometric {
                    key_alias,
                    os_blob,
                    nonce,
                    wrapped_mk,
                } => {
                    e.map(5)?;
                    e.u8(0)?.u8(SLOT_BIOMETRIC)?;
                    e.u8(1)?.str(key_alias)?;
                    e.u8(2)?.bytes(os_blob)?;
                    e.u8(3)?.bytes(nonce)?;
                    e.u8(4)?.bytes(wrapped_mk)?;
                }
            }
        }

        e.u8(4)?.bytes(&self.key_check)?;
        ensure!(
            out.len() <= MAX_VAULT_META_BYTES,
            "encoded vault.meta exceeds {MAX_VAULT_META_BYTES} bytes"
        );
        Ok(out)
    }

    /// Decode and strictly validate `vault.meta` bytes (spec/vault.md §3).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() >= VAULT_HEADER_LEN,
            "vault.meta shorter than header"
        );
        ensure!(
            bytes.len() <= MAX_VAULT_META_BYTES,
            "vault.meta exceeds {MAX_VAULT_META_BYTES} bytes"
        );
        ensure!(
            &bytes[0..8] == VAULT_MAGIC,
            "not a Tycus vault.meta (bad magic)"
        );
        if bytes[8] == VAULT_VERSION_V1 {
            bail!(
                "vault.meta from a development build is not supported; reinstall or restore a backup"
            );
        }
        ensure!(
            bytes[8] == VAULT_VERSION,
            "unsupported vault.meta version {}",
            bytes[8]
        );
        ensure!(
            bytes[9] == VAULT_FLAGS,
            "unsupported vault.meta flags {:#04x}",
            bytes[9]
        );

        let mut d = Decoder::new(&bytes[VAULT_HEADER_LEN..]);
        let entries = d
            .map()?
            .ok_or_else(|| anyhow!("vault.meta CBOR map must have definite length"))?;

        let mut vault_id: Option<[u8; 16]> = None;
        let mut cipher_suite: Option<u8> = None;
        let mut lock_policy: Option<LockPolicy> = None;
        let mut slots: Option<Vec<Slot>> = None;
        let mut key_check: Option<[u8; 32]> = None;

        for _ in 0..entries {
            match d.u8()? {
                0 => {
                    ensure!(vault_id.is_none(), "duplicate vault_id");
                    vault_id = Some(exact_bytes::<16>(d.bytes()?, "vault_id")?);
                }
                1 => {
                    ensure!(cipher_suite.is_none(), "duplicate cipher_suite");
                    cipher_suite = Some(d.u8()?);
                }
                2 => {
                    ensure!(lock_policy.is_none(), "duplicate lock_policy");
                    lock_policy = Some(decode_lock_policy(&mut d)?);
                }
                3 => {
                    ensure!(slots.is_none(), "duplicate slots");
                    let n = d
                        .array()?
                        .ok_or_else(|| anyhow!("slots array must have definite length"))?;
                    ensure!(n <= 8, "too many vault slots ({n})");
                    let mut list = Vec::with_capacity(n as usize);
                    for _ in 0..n {
                        list.push(decode_slot(&mut d)?);
                    }
                    slots = Some(list);
                }
                4 => {
                    ensure!(key_check.is_none(), "duplicate key_check");
                    key_check = Some(exact_bytes::<32>(d.bytes()?, "key_check")?);
                }
                k => bail!("unknown vault.meta key {k}"),
            }
        }
        ensure!(
            d.position() == bytes.len() - VAULT_HEADER_LEN,
            "trailing bytes after vault.meta CBOR map"
        );

        let meta = Self {
            vault_id: vault_id.ok_or_else(|| anyhow!("missing vault_id"))?,
            cipher_suite: cipher_suite.ok_or_else(|| anyhow!("missing cipher_suite"))?,
            lock_policy: lock_policy.ok_or_else(|| anyhow!("missing lock_policy"))?,
            slots: slots.ok_or_else(|| anyhow!("missing slots"))?,
            key_check: key_check.ok_or_else(|| anyhow!("missing key_check"))?,
        };
        meta.validate()?;
        Ok(meta)
    }

    pub fn load(data_dir: &Path) -> Result<Self> {
        reject_symlink(data_dir, "data directory")?;
        let path = data_dir.join(VAULT_META_FILE);
        let bytes = read_bounded_inner(&path, MAX_VAULT_META_BYTES, true)?;
        Self::decode(&bytes)
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let bytes = self.encode()?;
        write_private_atomic_with_sync_hook(&data_dir.join(VAULT_META_FILE), &bytes, || {
            #[cfg(feature = "test-failpoints")]
            if VAULT_META_SYNC_FAIL_ONCE.swap(false, std::sync::atomic::Ordering::SeqCst) {
                bail!("injected failpoint: vault.meta directory sync failed after rename");
            }
            Ok(())
        })
    }
}

#[cfg(feature = "test-failpoints")]
static VAULT_META_SYNC_FAIL_ONCE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Test-only failpoint: fail the next [`VaultMeta::save`] right after the atomic
/// `rename` lands, before `sync_dir` succeeds ("rename landed, directory sync failed").
#[cfg(feature = "test-failpoints")]
pub fn arm_vault_meta_sync_fail_once() {
    VAULT_META_SYNC_FAIL_ONCE.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Reject `path` if it exists and is a symbolic link.
fn reject_symlink(path: &Path, label: &str) -> Result<()> {
    let _ = path_exists_no_symlink(path, label)?;
    Ok(())
}

/// Return `Ok(true)` if `path` exists and is not a symlink, `Ok(false)` on
/// confirmed `NotFound`, and `Err` for symlinks or lookup errors.
fn path_exists_no_symlink(path: &Path, label: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(
                !m.file_type().is_symlink(),
                "refusing symlinked {label} at {}",
                path.display()
            );
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(anyhow::Error::new(e).context(format!("inspecting {}", path.display()))),
    }
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    read_bounded_inner(path, max_bytes, false)
}

fn read_bounded_inner(path: &Path, max_bytes: usize, require_private: bool) -> Result<Vec<u8>> {
    reject_symlink(path, "file")?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = f
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    #[cfg(unix)]
    if require_private {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        ensure!(
            mode & 0o077 == 0,
            "{} is readable by others ({mode:o})",
            path.display()
        );
    }
    #[cfg(not(unix))]
    let _ = require_private;
    ensure!(
        meta.len() <= max_bytes as u64,
        "{} exceeds maximum size of {max_bytes} bytes",
        path.display()
    );
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        buf.len() <= max_bytes,
        "{} exceeds maximum size of {max_bytes} bytes",
        path.display()
    );
    Ok(buf)
}

fn exact_bytes<const N: usize>(slice: &[u8], name: &str) -> Result<[u8; N]> {
    slice
        .try_into()
        .map_err(|_| anyhow!("{name} must be {N} bytes (got {})", slice.len()))
}

fn decode_lock_policy(d: &mut Decoder<'_>) -> Result<LockPolicy> {
    let entries = d
        .map()?
        .ok_or_else(|| anyhow!("lock_policy map must have definite length"))?;
    let mut timeout_s: Option<u32> = None;
    let mut hide_in_switcher: Option<bool> = None;
    let mut passcode_kind: Option<PasscodeKind> = None;
    let mut wipe_after_failures: Option<u8> = None;
    let mut seen_wipe = false;

    for _ in 0..entries {
        match d.u8()? {
            0 => {
                ensure!(timeout_s.is_none(), "duplicate timeout_s");
                timeout_s = Some(d.u32()?);
            }
            1 => {
                ensure!(hide_in_switcher.is_none(), "duplicate hide_in_switcher");
                hide_in_switcher = Some(d.bool()?);
            }
            2 => {
                ensure!(passcode_kind.is_none(), "duplicate passcode_kind");
                passcode_kind = Some(PasscodeKind::from_u8(d.u8()?)?);
            }
            3 => {
                ensure!(!seen_wipe, "duplicate wipe_after_failures");
                seen_wipe = true;
                if d.datatype()? == minicbor::data::Type::Null {
                    d.null()?;
                } else {
                    wipe_after_failures = Some(d.u8()?);
                }
            }
            k => bail!("unknown lock_policy key {k}"),
        }
    }
    let policy = LockPolicy {
        timeout_s: timeout_s.ok_or_else(|| anyhow!("missing lock_policy.timeout_s"))?,
        hide_in_switcher: hide_in_switcher
            .ok_or_else(|| anyhow!("missing lock_policy.hide_in_switcher"))?,
        passcode_kind: passcode_kind.ok_or_else(|| anyhow!("missing lock_policy.passcode_kind"))?,
        wipe_after_failures,
    };
    policy.validate()?;
    Ok(policy)
}

fn decode_slot(d: &mut Decoder<'_>) -> Result<Slot> {
    let entries = d
        .map()?
        .ok_or_else(|| anyhow!("slot map must have definite length"))?;
    let mut slot_type: Option<u8> = None;
    let mut key_alias: Option<String> = None;
    let mut os_blob: Option<Vec<u8>> = None;
    let mut kdf: Option<u8> = None;
    let mut m_cost_kib: Option<u32> = None;
    let mut t_cost: Option<u32> = None;
    let mut p_cost: Option<u8> = None;
    let mut salt: Option<[u8; 16]> = None;
    let mut nonce: Option<[u8; 12]> = None;
    let mut wrapped_mk: Option<[u8; 48]> = None;

    // Key 0 must identify the slot type so subsequent key meanings are unambiguous.
    for i in 0..entries {
        let key = d.u8()?;
        if i == 0 {
            ensure!(key == 0, "slot map must begin with key 0 (slot_type)");
            slot_type = Some(d.u8()?);
            continue;
        }
        match (slot_type, key) {
            (Some(SLOT_DEVICE | SLOT_BIOMETRIC), 1) => {
                ensure!(key_alias.is_none(), "duplicate key_alias");
                key_alias = Some(d.str()?.to_owned());
            }
            (Some(SLOT_DEVICE | SLOT_BIOMETRIC), 2) => {
                ensure!(os_blob.is_none(), "duplicate os_blob");
                let b = d.bytes()?;
                ensure!(
                    b.len() <= MAX_OS_BLOB_BYTES,
                    "os_blob exceeds {MAX_OS_BLOB_BYTES} bytes (got {})",
                    b.len()
                );
                os_blob = Some(b.to_vec());
            }
            (Some(SLOT_DEVICE | SLOT_BIOMETRIC), 3) => {
                ensure!(nonce.is_none(), "duplicate nonce");
                nonce = Some(exact_bytes::<12>(d.bytes()?, "os slot nonce")?);
            }
            (Some(SLOT_DEVICE | SLOT_BIOMETRIC), 4) => {
                ensure!(wrapped_mk.is_none(), "duplicate wrapped_mk");
                wrapped_mk = Some(exact_bytes::<48>(d.bytes()?, "os slot wrapped_mk")?);
            }

            (Some(SLOT_PASSCODE), 1) => {
                ensure!(kdf.is_none(), "duplicate kdf");
                kdf = Some(d.u8()?);
            }
            (Some(SLOT_PASSCODE), 2) => {
                ensure!(m_cost_kib.is_none(), "duplicate m_cost_kib");
                m_cost_kib = Some(d.u32()?);
            }
            (Some(SLOT_PASSCODE), 3) => {
                ensure!(t_cost.is_none(), "duplicate t_cost");
                t_cost = Some(d.u32()?);
            }
            (Some(SLOT_PASSCODE), 4) => {
                ensure!(p_cost.is_none(), "duplicate p_cost");
                p_cost = Some(d.u8()?);
            }
            (Some(SLOT_PASSCODE), 5) => {
                ensure!(salt.is_none(), "duplicate salt");
                salt = Some(exact_bytes::<16>(d.bytes()?, "passcode salt")?);
            }
            (Some(SLOT_PASSCODE), 6) => {
                ensure!(nonce.is_none(), "duplicate nonce");
                nonce = Some(exact_bytes::<12>(d.bytes()?, "passcode nonce")?);
            }
            (Some(SLOT_PASSCODE), 7) => {
                ensure!(wrapped_mk.is_none(), "duplicate wrapped_mk");
                wrapped_mk = Some(exact_bytes::<48>(d.bytes()?, "passcode wrapped_mk")?);
            }

            (st, k) => bail!("unknown slot key {k} for slot_type {st:?}"),
        }
    }

    match slot_type {
        Some(SLOT_DEVICE) => Ok(Slot::Device {
            key_alias: key_alias.ok_or_else(|| anyhow!("missing device key_alias"))?,
            os_blob: os_blob.ok_or_else(|| anyhow!("missing device os_blob"))?,
            nonce: nonce.ok_or_else(|| anyhow!("missing device nonce"))?,
            wrapped_mk: wrapped_mk.ok_or_else(|| anyhow!("missing device wrapped_mk"))?,
        }),
        Some(SLOT_PASSCODE) => Ok(Slot::Passcode {
            kdf: kdf.ok_or_else(|| anyhow!("missing passcode kdf"))?,
            kdf_params: VaultKdfParams {
                m_cost_kib: m_cost_kib.ok_or_else(|| anyhow!("missing passcode m_cost_kib"))?,
                t_cost: t_cost.ok_or_else(|| anyhow!("missing passcode t_cost"))?,
                p_cost: p_cost.ok_or_else(|| anyhow!("missing passcode p_cost"))?,
            },
            salt: salt.ok_or_else(|| anyhow!("missing passcode salt"))?,
            nonce: nonce.ok_or_else(|| anyhow!("missing passcode nonce"))?,
            wrapped_mk: wrapped_mk.ok_or_else(|| anyhow!("missing passcode wrapped_mk"))?,
        }),
        Some(SLOT_BIOMETRIC) => Ok(Slot::Biometric {
            key_alias: key_alias.ok_or_else(|| anyhow!("missing biometric key_alias"))?,
            os_blob: os_blob.ok_or_else(|| anyhow!("missing biometric os_blob"))?,
            nonce: nonce.ok_or_else(|| anyhow!("missing biometric nonce"))?,
            wrapped_mk: wrapped_mk.ok_or_else(|| anyhow!("missing biometric wrapped_mk"))?,
        }),
        other => bail!("unsupported vault slot_type {other:?}"),
    }
}

// ---- Desktop file key store (<root>/.keys/<alias>, spec/vault.md §3) ----

/// Desktop file-backed key store at `<root>/.keys/<alias>` (private modes,
/// `O_NOFOLLOW`, create-only, strict alias validation). On Android and iOS all
/// operations return an error so a mobile build can never touch file keys.
pub mod file_key_store {
    use super::*;

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn keys_dir(root: &Path) -> Result<PathBuf> {
        reject_symlink(root, "profile root directory")?;
        let dir = root.join(FILE_KEY_STORE_DIR);
        reject_symlink(&dir, FILE_KEY_STORE_DIR)?;
        Ok(dir)
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn ensure_keys_dir(root: &Path) -> Result<PathBuf> {
        let dir = keys_dir(root)?;
        let parent = dir.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(parent) = parent {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => {
                sync_dir(parent.unwrap_or_else(|| Path::new(".")))?;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!("creating {}", dir.display())));
            }
        }
        let meta = fs::symlink_metadata(&dir).with_context(|| format!("stat {}", dir.display()))?;
        ensure!(
            meta.file_type().is_dir(),
            "{} is not a directory",
            dir.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            ensure!(
                mode & 0o077 == 0,
                "{} is accessible by others ({mode:o})",
                dir.display()
            );
        }
        Ok(dir)
    }

    /// Create a fresh 32-byte key at `<root>/.keys/<alias>` (create-only; fails if it exists).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn create(root: &Path, alias: &str) -> Result<Zeroizing<[u8; 32]>> {
        validate_any_key_alias(alias)?;
        let dir = ensure_keys_dir(root)?;
        let path = dir.join(alias);
        reject_symlink(&path, "file key")?;

        let mut kek = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(kek.as_mut());

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts
            .open(&path)
            .with_context(|| format!("creating file key {}", path.display()))?;
        f.write_all(kek.as_ref())?;
        f.sync_all()?;
        drop(f);
        sync_dir(&dir)?;
        Ok(kek)
    }

    /// Open and read the 32-byte key at `<root>/.keys/<alias>`.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn open(root: &Path, alias: &str) -> Result<Zeroizing<[u8; 32]>> {
        validate_any_key_alias(alias)?;
        let dir = keys_dir(root)?;
        let path = dir.join(alias);
        reject_symlink(&path, "file key")?;

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let f = opts
            .open(&path)
            .with_context(|| format!("opening file key {}", path.display()))?;
        let meta = f
            .metadata()
            .with_context(|| format!("stat file key {}", path.display()))?;
        ensure!(meta.is_file(), "{} is not a regular file", path.display());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            ensure!(
                mode & 0o077 == 0,
                "{} is readable by others ({mode:o})",
                path.display()
            );
        }
        ensure!(
            meta.len() == 32,
            "file key {} must be 32 bytes (got {})",
            path.display(),
            meta.len()
        );
        let mut raw = Zeroizing::new(Vec::with_capacity(32));
        f.take(33)
            .read_to_end(&mut raw)
            .with_context(|| format!("reading file key {}", path.display()))?;
        ensure!(
            raw.len() == 32,
            "file key {} must be 32 bytes",
            path.display()
        );
        let mut kek = Zeroizing::new([0u8; 32]);
        kek.copy_from_slice(&raw);
        Ok(kek)
    }

    /// Delete `<root>/.keys/<alias>` if present.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn delete(root: &Path, alias: &str) -> Result<()> {
        validate_any_key_alias(alias)?;
        let dir = keys_dir(root)?;
        if !dir.exists() {
            return Ok(());
        }
        let path = dir.join(alias);
        reject_symlink(&path, "file key")?;
        remove_file_if_exists(&path)?;
        sync_dir(&dir)?;
        Ok(())
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn create(_root: &Path, _alias: &str) -> Result<Zeroizing<[u8; 32]>> {
        bail!("desktop file key store is not supported on mobile builds")
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn open(_root: &Path, _alias: &str) -> Result<Zeroizing<[u8; 32]>> {
        bail!("desktop file key store is not supported on mobile builds")
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn delete(_root: &Path, _alias: &str) -> Result<()> {
        bail!("desktop file key store is not supported on mobile builds")
    }
}

/// Create a new `Passcode`-only `VaultMeta` (for CLI / tests).
pub fn create_passcode_vault(
    passcode: &str,
    kind: PasscodeKind,
    kdf_params: VaultKdfParams,
) -> Result<(VaultMeta, MasterKey, VaultKeys)> {
    validate_new_passcode(passcode, kind)?;
    let vault_id = generate_vault_id();
    let mk = MasterKey::generate();
    let slot = wrap_passcode_slot(&vault_id, &mk, passcode, kind, kdf_params)?;
    let meta = VaultMeta::new(vault_id, &mk, LockPolicy::with_passcode(kind), vec![slot])?;
    let keys = mk.derive(vault_id);
    Ok((meta, mk, keys))
}

// ---- Brute-force backoff & opt-in wipe (spec/vault.md §5) ---------------

/// Persisted failed passcode attempt state (`vault.backoff`, spec/vault.md §5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultBackoff {
    pub consecutive_failures: u32,
    pub locked_until_unix_s: i64,
}

/// Result of recording a failed passcode attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureOutcome {
    Cooldown {
        consecutive_failures: u32,
        delay_s: u64,
        locked_until_unix_s: i64,
    },
    WipeRequired {
        consecutive_failures: u32,
    },
}

fn unix_now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl VaultBackoff {
    /// Exponential backoff delay in seconds for `consecutive_failures` (spec/vault.md §5).
    pub fn delay_for_failures(consecutive_failures: u32) -> i64 {
        match consecutive_failures {
            0..=5 => 0,
            6 => 30,
            7 => 60,
            8 => 300,
            _ => MAX_BACKOFF_SECS,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(24);
        let mut e = Encoder::new(&mut out);
        e.map(2)?;
        e.u8(0)?.u32(self.consecutive_failures)?;
        e.u8(1)?.i64(self.locked_until_unix_s)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let entries = d
            .map()?
            .ok_or_else(|| anyhow!("vault.backoff map must have definite length"))?;
        let mut failures: Option<u32> = None;
        let mut until: Option<i64> = None;
        for _ in 0..entries {
            match d.u8()? {
                0 => {
                    ensure!(failures.is_none(), "duplicate consecutive_failures");
                    failures = Some(d.u32()?);
                }
                1 => {
                    ensure!(until.is_none(), "duplicate locked_until_unix_s");
                    until = Some(d.i64()?);
                }
                k => bail!("unknown vault.backoff key {k}"),
            }
        }
        ensure!(
            d.position() == bytes.len(),
            "trailing bytes in vault.backoff"
        );
        Ok(Self {
            consecutive_failures: failures
                .ok_or_else(|| anyhow!("missing consecutive_failures"))?,
            locked_until_unix_s: until.ok_or_else(|| anyhow!("missing locked_until_unix_s"))?,
        })
    }

    /// Load `vault.backoff` at `now_s`:
    /// - Missing file → `(0, 0)`.
    /// - Corrupted/unreadable file → conservative reset `(1, now_s + 30)` (spec/vault.md §5).
    /// - Clamps `locked_until_unix_s` so `locked_until_unix_s - now_s <= 900` against clock rollback
    ///   and persists the clamped timestamp so subsequent restarts do not roll the cooldown forever.
    pub fn load_at(data_dir: &Path, now_s: i64) -> Self {
        if reject_symlink(data_dir, "data directory").is_err() {
            return Self {
                consecutive_failures: 1,
                locked_until_unix_s: now_s.saturating_add(30),
            };
        }
        let path = data_dir.join(VAULT_BACKOFF_FILE);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Self::default(),
            Ok(m) if m.file_type().is_file() => {}
            // Symlink (including dangling), non-regular file, or lookup error:
            // fall through to conservative reset rather than resetting to 0.
            _ => {
                let conservative = Self {
                    consecutive_failures: 1,
                    locked_until_unix_s: now_s.saturating_add(30),
                };
                let _ = conservative.save(data_dir);
                return conservative;
            }
        }
        match read_bounded(&path, MAX_VAULT_BACKOFF_BYTES)
            .ok()
            .and_then(|b| Self::decode(&b).ok())
        {
            Some(mut b) => {
                if b.locked_until_unix_s > now_s.saturating_add(MAX_BACKOFF_SECS) {
                    b.locked_until_unix_s = now_s.saturating_add(MAX_BACKOFF_SECS);
                    let _ = b.save(data_dir);
                }
                b
            }
            None => {
                let conservative = Self {
                    consecutive_failures: 1,
                    locked_until_unix_s: now_s.saturating_add(30),
                };
                let _ = conservative.save(data_dir);
                conservative
            }
        }
    }

    pub fn load(data_dir: &Path) -> Self {
        Self::load_at(data_dir, unix_now_s())
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let bytes = self.encode()?;
        write_private_atomic(&data_dir.join(VAULT_BACKOFF_FILE), &bytes)
    }

    /// Remaining cooldown seconds (clamped to `0..=900`).
    pub fn remaining_lockout_s(&self, now_s: i64) -> u64 {
        let delta = self.locked_until_unix_s.saturating_sub(now_s);
        delta.clamp(0, MAX_BACKOFF_SECS) as u64
    }

    /// Increment `consecutive_failures`, persist atomically *before* returning,
    /// and check whether `wipe_after_failures` was reached (spec/vault.md §5).
    pub fn record_failure_at(
        data_dir: &Path,
        now_s: i64,
        wipe_after_failures: Option<u8>,
    ) -> Result<FailureOutcome> {
        let mut state = Self::load_at(data_dir, now_s);
        let had_prior = state.consecutive_failures > 0;
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        let delay = Self::delay_for_failures(state.consecutive_failures);
        // Never shorten an active clamped cooldown (e.g., from a corrupt-file
        // conservative 30 s reset) when recording a subsequent failure.
        let scheduled = now_s.saturating_add(delay);
        state.locked_until_unix_s = if had_prior {
            state
                .locked_until_unix_s
                .min(now_s.saturating_add(MAX_BACKOFF_SECS))
                .max(scheduled)
        } else {
            scheduled
        };
        let effective_delay_s = state.remaining_lockout_s(now_s);
        state.save(data_dir)?;

        if let Some(limit) = wipe_after_failures
            && limit >= MIN_WIPE_AFTER_FAILURES
            && state.consecutive_failures >= u32::from(limit)
        {
            return Ok(FailureOutcome::WipeRequired {
                consecutive_failures: state.consecutive_failures,
            });
        }
        Ok(FailureOutcome::Cooldown {
            consecutive_failures: state.consecutive_failures,
            delay_s: effective_delay_s,
            locked_until_unix_s: state.locked_until_unix_s,
        })
    }

    pub fn record_failure(
        data_dir: &Path,
        wipe_after_failures: Option<u8>,
    ) -> Result<FailureOutcome> {
        Self::record_failure_at(data_dir, unix_now_s(), wipe_after_failures)
    }

    /// Reset backoff state to zero on successful unlock (passcode or biometric).
    pub fn reset(data_dir: &Path) -> Result<()> {
        reject_symlink(data_dir, "data directory")?;
        let path = data_dir.join(VAULT_BACKOFF_FILE);
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_dir(data_dir)?;
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(anyhow::Error::new(e).context(format!("removing {}", path.display()))),
        }
    }
}

/// Crypto-shred-first local data wipe (spec/vault.md §5).
///
/// Decodes `vault.meta` up front (without failing on lax permissions and
/// without following symlinks), removes `vault.meta`, any `.vault.meta.tmp.*`
/// left by an interrupted write (it holds the wrapped master key too) and
/// `node.key` first + `fsync(data_dir)`, then sweeps all remaining entries
/// best-effort (returning the first non-`NotFound` error, if any). Once
/// `vault.meta` and its temporaries are durably gone (each `remove_file`
/// returned `Ok` or `NotFound` and Phase 1 `sync_dir` succeeded),
/// `delete_os_keys` is invoked even if Phase 2 encounters an error so OS/file
/// keys are never orphaned after `vault.meta` is unlinked—and never deleted
/// while a copy may still exist on disk (spec/vault.md §3/§5). A caller that
/// must act on the shred whatever Phase 2 did learns of it from that call.
pub fn wipe_data_dir<F>(data_dir: &Path, mut delete_os_keys: F) -> Result<()>
where
    F: FnMut(&VaultMeta),
{
    reject_symlink(data_dir, "data directory")?;
    let meta_path = data_dir.join(VAULT_META_FILE);
    let saved_meta = read_bounded(&meta_path, MAX_VAULT_META_BYTES)
        .ok()
        .and_then(|bytes| VaultMeta::decode(&bytes).ok());

    let mut first_err: Option<anyhow::Error> = None;
    let record_err = |first_err: &mut Option<anyhow::Error>, res: std::io::Result<()>, p: &Path| {
        if let Err(e) = res
            && e.kind() != ErrorKind::NotFound
            && first_err.is_none()
        {
            *first_err = Some(anyhow::Error::new(e).context(format!("removing {}", p.display())));
        }
    };

    // Phase 1: crypto-shred key material first and fsync dir.
    let mut meta_unlinked = true;
    let mut wrapped = vec![meta_path];
    match fs::read_dir(data_dir).and_then(|dir| dir.collect::<std::io::Result<Vec<_>>>()) {
        Ok(entries) => wrapped.extend(
            entries
                .iter()
                .filter(|e| {
                    let name = e.file_name();
                    name.as_encoded_bytes()
                        .starts_with(VAULT_META_TMP_PREFIX.as_bytes())
                })
                .map(fs::DirEntry::path),
        ),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        // Unlisted, a temporary may remain: not durably gone.
        Err(e) => {
            meta_unlinked = false;
            first_err = Some(anyhow::Error::new(e).context("reading data_dir for wipe"));
        }
    }
    for path in &wrapped {
        let res = fs::remove_file(path);
        meta_unlinked &= !res.as_ref().is_err_and(|e| e.kind() != ErrorKind::NotFound);
        record_err(&mut first_err, res, path);
    }
    let key_path = data_dir.join("node.key");
    record_err(&mut first_err, fs::remove_file(&key_path), &key_path);
    let phase1_synced = match sync_dir(data_dir) {
        Ok(()) => true,
        Err(e) => {
            if first_err.is_none() {
                first_err = Some(e);
            }
            false
        }
    };
    let meta_durably_gone = meta_unlinked && phase1_synced;

    // Phase 2: remove all remaining node, chat, media, config, and temp files.
    if data_dir.is_dir() {
        match fs::read_dir(data_dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(
                                    anyhow::Error::new(e)
                                        .context("reading data_dir entry for wipe"),
                                );
                            }
                            continue;
                        }
                    };
                    let path = entry.path();
                    match entry.file_type() {
                        Ok(ft) if ft.is_dir() => {
                            record_err(&mut first_err, fs::remove_dir_all(&path), &path);
                        }
                        Ok(_) => record_err(&mut first_err, fs::remove_file(&path), &path),
                        Err(e) => record_err(&mut first_err, Err(e), &path),
                    }
                }
            }
            Err(e) if e.kind() != ErrorKind::NotFound && first_err.is_none() => {
                first_err = Some(anyhow::Error::new(e).context("reading data_dir for wipe"));
            }
            Err(_) => {}
        }
        if let Err(e) = sync_dir(data_dir)
            && first_err.is_none()
        {
            first_err = Some(e);
        }
    }
    if meta_durably_gone && let Some(meta) = &saved_meta {
        delete_os_keys(meta);
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}

// ---- SQLCipher helpers (spec/vault.md §4.2) -----------------------------

/// Format a 32-byte key as `x'<64 lowercase hex>'` directly inside a stack
/// `Zeroizing<[u8; 67]>` buffer with zero unzeroized heap allocations.
fn format_sqlcipher_raw_key(key: &[u8; 32]) -> Zeroizing<[u8; 67]> {
    let mut buf = Zeroizing::new([0u8; 67]);
    buf[0] = b'x';
    buf[1] = b'\'';
    HEXLOWER.encode_mut(key, &mut buf[2..66]);
    buf[66] = b'\'';
    buf
}

/// Apply a raw 256-bit SQLCipher key via `sqlite3_key_v2` using a stack
/// `Zeroizing<[u8; 67]>` buffer and pin SQLCipher 4 parameters in the exact
/// order required by spec/vault.md §4.2.
///
/// Pass `validate_existing = false` when the caller must apply `PRAGMA
/// locking_mode = EXCLUSIVE` before the first read, then call
/// [`validate_sqlcipher_key`].
pub(crate) fn apply_sqlcipher_key(
    conn: &Connection,
    key: &[u8; 32],
    validate_existing: bool,
) -> Result<()> {
    let hex = format_sqlcipher_raw_key(key);
    // SAFETY: `conn.handle()` is a live `sqlite3*`, `c"main"` is NUL-terminated,
    // and `hex` remains live for the duration of the call.
    let rc = unsafe {
        ffi::sqlite3_key_v2(
            conn.handle(),
            c"main".as_ptr(),
            hex.as_ptr().cast(),
            hex.len() as c_int,
        )
    };
    ensure!(rc == ffi::SQLITE_OK, "sqlite3_key_v2 failed (rc={rc})");

    conn.pragma_update(None, "cipher_compatibility", 4)?;
    conn.pragma_update(None, "cipher_page_size", ENCRYPTED_PAGE_SIZE)?;
    conn.pragma_update(None, "cipher_plaintext_header_size", 0)?;
    conn.pragma_update(None, "cipher_memory_security", "ON")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;

    if validate_existing {
        validate_sqlcipher_key(conn)?;
    }
    Ok(())
}

/// Verify an already-keyed SQLCipher connection can decrypt page 1.
pub(crate) fn validate_sqlcipher_key(conn: &Connection) -> Result<()> {
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .context("validating SQLCipher database key")?;
    Ok(())
}

/// Deduplicate `sqlite_sequence` after `sqlcipher_export` (spec/vault.md §4.2)
/// inside a single `BEGIN IMMEDIATE` transaction without creating a `TEMP TABLE`.
pub(crate) fn dedup_sqlite_sequence(conn: &Connection) -> Result<()> {
    dedup_sqlite_sequence_in_schema(conn, "main")
}

fn dedup_sqlite_sequence_in_schema(conn: &Connection, schema: &str) -> Result<()> {
    let (master, seq_table) = match schema {
        "main" => ("sqlite_master", "sqlite_sequence"),
        "_tycus_plain" => ("_tycus_plain.sqlite_master", "_tycus_plain.sqlite_sequence"),
        other => bail!("unsupported schema {other:?} for sqlite_sequence deduplication"),
    };
    let has_seq: i64 = conn.query_row(
        &format!("SELECT count(*) FROM {master} WHERE type = 'table' AND name = 'sqlite_sequence'"),
        [],
        |r| r.get(0),
    )?;
    if has_seq == 0 {
        return Ok(());
    }
    let rows: Vec<(String, i64)> = {
        let mut st = conn.prepare(&format!(
            "SELECT name, MAX(seq) FROM {seq_table} GROUP BY name"
        ))?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let tx_res = (|| -> Result<()> {
        conn.execute(&format!("DELETE FROM {seq_table}"), [])?;
        for (name, seq) in &rows {
            conn.execute(
                &format!("INSERT INTO {seq_table} (name, seq) VALUES (?1, ?2)"),
                params![name, seq],
            )?;
        }
        Ok(())
    })();
    match tx_res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Remove a SQLite database file and any `-wal`, `-shm`, or `-journal` sidecars.
fn remove_db_and_sidecars(path: &Path) {
    let _ = fs::remove_file(path);
    let base = path.as_os_str();
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut p = base.to_os_string();
        p.push(suffix);
        let _ = fs::remove_file(PathBuf::from(p));
    }
}

/// Export an already-open plaintext SQLite connection (file-backed or in-memory)
/// into a newly created SQLCipher 4 database at `enc_path` (mode `0600`,
/// 4096 B pages), verify `PRAGMA integrity_check == "ok"`, and `fsync(enc_path)`.
pub(crate) fn export_plaintext_conn_to_encrypted(
    plain_conn: &Connection,
    enc_path: &Path,
    key: &[u8; 32],
    dedup_sequence: bool,
) -> Result<()> {
    remove_db_and_sidecars(enc_path);
    create_private_empty(enc_path)?;

    plain_conn.pragma_update(None, "trusted_schema", "OFF")?;
    plain_conn.pragma_update(None, "cipher_memory_security", "ON")?;
    plain_conn.pragma_update(None, "temp_store", "MEMORY")?;

    let key_buf = format_sqlcipher_raw_key(key);
    let key_str = std::str::from_utf8(key_buf.as_ref()).expect("ASCII hex");
    plain_conn.execute(
        "ATTACH DATABASE ?1 AS _tycus_enc KEY ?2",
        params![
            enc_path.to_str().ok_or_else(|| anyhow!("non-UTF-8 path"))?,
            key_str
        ],
    )?;
    let export_res = (|| -> Result<()> {
        plain_conn.pragma_update(Some("_tycus_enc"), "cipher_compatibility", 4)?;
        plain_conn.pragma_update(Some("_tycus_enc"), "cipher_page_size", ENCRYPTED_PAGE_SIZE)?;
        plain_conn.pragma_update(Some("_tycus_enc"), "cipher_plaintext_header_size", 0)?;
        plain_conn.query_row("SELECT sqlcipher_export('_tycus_enc')", [], |_| Ok(()))?;
        Ok(())
    })();
    let _ = plain_conn.execute("DETACH DATABASE _tycus_enc", []);
    export_res?;

    // Re-open encrypted destination, harden connection before any schema read,
    // deduplicate sqlite_sequence if needed, and verify integrity.
    {
        let enc = Connection::open(enc_path)
            .with_context(|| format!("opening encrypted db {}", enc_path.display()))?;
        apply_sqlcipher_key(&enc, key, false)?;
        crate::store::harden_untrusted_sqlite(&enc)?;
        validate_sqlcipher_key(&enc)?;
        if dedup_sequence {
            dedup_sqlite_sequence(&enc)?;
        }
        let mut st = enc.prepare("PRAGMA integrity_check")?;
        let results: Vec<String> = st
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        ensure!(
            results.len() == 1 && results[0] == "ok",
            "encrypted db {} failed integrity_check: {results:?}",
            enc_path.display()
        );
    }

    File::open(enc_path)
        .with_context(|| format!("opening {} for fsync", enc_path.display()))?
        .sync_all()?;
    Ok(())
}

/// Export an already-open, already-sanitized SQLCipher connection into an
/// attached `:memory:` SQLite database and serialize it directly to RAM so
/// plaintext chat history never touches disk (spec/vault.md §6).
#[cfg(all(feature = "backup", feature = "chat"))]
pub(crate) fn export_encrypted_conn_to_plaintext_bytes(
    enc_conn: &Connection,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    enc_conn.execute("ATTACH DATABASE ':memory:' AS _tycus_plain KEY ''", [])?;
    let export_res = (|| -> Result<Zeroizing<Vec<u8>>> {
        enc_conn.pragma_update(Some("_tycus_plain"), "secure_delete", "ON")?;
        enc_conn.query_row("SELECT sqlcipher_export('_tycus_plain')", [], |_| Ok(()))?;
        dedup_sqlite_sequence_in_schema(enc_conn, "_tycus_plain")?;
        crate::chat::serialize_db_schema(enc_conn, c"_tycus_plain", max_bytes)
    })();
    let _ = enc_conn.execute("DETACH DATABASE _tycus_plain", []);
    export_res
}

// ---- Crash-safe encrypted profile initialization (spec/vault.md §6) -----

/// Marker stored in `<data_dir>/.vault_migrating` during crash-safe encrypted
/// profile initialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationMarker {
    pub vault_id: [u8; 16],
    pub key_alias: String,
}

impl MigrationMarker {
    /// Enforce strict `key_alias` syntax for `self.vault_id` (spec/vault.md §3, §6).
    pub fn validate(&self) -> Result<()> {
        validate_key_alias(&self.key_alias, &self.vault_id, "device")?;
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(64);
        let mut e = Encoder::new(&mut out);
        e.map(2)?;
        e.u8(0)?.bytes(&self.vault_id)?;
        e.u8(1)?.str(&self.key_alias)?;
        Ok(out)
    }

    #[cfg(test)]
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let entries = d
            .map()?
            .ok_or_else(|| anyhow!("migration marker map must have definite length"))?;
        let mut vault_id: Option<[u8; 16]> = None;
        let mut key_alias: Option<String> = None;
        for _ in 0..entries {
            match d.u8()? {
                0 => {
                    ensure!(vault_id.is_none(), "duplicate vault_id in migration marker");
                    vault_id = Some(exact_bytes::<16>(d.bytes()?, "vault_id")?);
                }
                1 => {
                    ensure!(
                        key_alias.is_none(),
                        "duplicate key_alias in migration marker"
                    );
                    key_alias = Some(d.str()?.to_owned());
                }
                k => bail!("unknown migration marker key {k}"),
            }
        }
        ensure!(
            d.position() == bytes.len(),
            "trailing bytes in migration marker"
        );
        let marker = Self {
            vault_id: vault_id.ok_or_else(|| anyhow!("missing vault_id"))?,
            key_alias: key_alias.ok_or_else(|| anyhow!("missing key_alias"))?,
        };
        marker.validate()?;
        Ok(marker)
    }
}

/// Unconditionally create/open `<data_dir>/chat.lock` (mode `0600`) and acquire
/// a non-blocking exclusive `flock` so concurrent first-startup `Chat::open`,
/// vault initialization, and crash recovery serialize with zero TOCTOU window.
#[cfg(unix)]
fn acquire_profile_chat_lock(data_dir: &Path) -> Result<File> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let chat_lock = data_dir.join("chat.lock");
    reject_symlink(&chat_lock, "chat.lock")?;
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&chat_lock)
        .with_context(|| format!("opening {}", chat_lock.display()))?;
    // SAFETY: non-blocking advisory flock on a valid open fd.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::WouldBlock {
            bail!(
                "chat database in {} is locked by a running process; stop it before migrating",
                data_dir.display()
            );
        }
        return Err(anyhow::Error::new(err).context("locking chat.lock for migration"));
    }
    Ok(f)
}

/// Result of [`recover_pending_migration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationRecovery {
    /// No `.vault_migrating` marker was present.
    None,
    /// Crash occurred before `vault.meta` commit; temporary files and marker were cleaned up.
    RolledBackPreCommit,
    /// Crash occurred after `vault.meta` commit; remaining `.enc.tmp` files were finalized idempotently.
    FinalizedPostCommit,
}

/// Optional crash-injection points for deterministic vault initialization
/// crash-recovery tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MigrationCrashPoint {
    BeforeCommit,
    BeforeAnyRename,
}

/// Check `<data_dir>/.vault_migrating` before normal vault startup (spec/vault.md §6).
///
/// Never deletes any OS or file key (spec/vault.md §3, key lifecycle rules):
/// pre-commit crashes clean staged temp files and `.vault_migrating`;
/// post-commit crashes finalize `node.key`/`node.conf` renames idempotently.
pub fn recover_pending_migration(data_dir: &Path) -> Result<MigrationRecovery> {
    reject_symlink(data_dir, "data directory")?;
    let marker_path = data_dir.join(VAULT_MIGRATING_FILE);
    if !path_exists_no_symlink(&marker_path, VAULT_MIGRATING_FILE)? {
        return Ok(MigrationRecovery::None);
    }
    #[cfg(unix)]
    let _chat_lock_guard = acquire_profile_chat_lock(data_dir)?;
    if !path_exists_no_symlink(&marker_path, VAULT_MIGRATING_FILE)? {
        return Ok(MigrationRecovery::None);
    }

    let meta_path = data_dir.join(VAULT_META_FILE);
    if !path_exists_no_symlink(&meta_path, VAULT_META_FILE)? {
        // Pre-commit crash: sweep staged temp files and `.vault_migrating`.
        // Never delete any OS key.
        for entry in fs::read_dir(data_dir)
            .with_context(|| format!("reading {} for pre-commit rollback", data_dir.display()))?
        {
            let entry = entry?;
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|s| s.to_str())
                && (name == "vault.meta.tmp"
                    || name.starts_with(VAULT_META_TMP_PREFIX)
                    || name.starts_with(".node.key.enc.tmp.tmp.")
                    || name.starts_with(".node.conf.enc.tmp.tmp.")
                    || name.starts_with("..vault_migrating.tmp.")
                    || name.ends_with(".enc.tmp"))
            {
                remove_file_if_exists(&p)?;
            }
        }
        remove_file_if_exists(&marker_path)?;
        sync_dir(data_dir)?;
        return Ok(MigrationRecovery::RolledBackPreCommit);
    }

    // Post-commit crash: finish staged renames idempotently.
    finalize_migration_step6(data_dir)?;
    Ok(MigrationRecovery::FinalizedPostCommit)
}

/// Crash-safely initialize a fresh encrypted vault directory using the
/// `.vault_migrating` journal and atomic `vault.meta` commit point
/// (spec/vault.md §6).
///
/// Refuses to overwrite any pre-existing `node.key`, `node.conf`, `node.db`,
/// `chat.db` (or their SQLite sidecars), `vault.meta`, or `.vault_migrating`.
/// Never deletes any OS or file key on error.
pub fn init_encrypted_dir(
    data_dir: &Path,
    conf_text: &str,
    meta: &VaultMeta,
    keys: &VaultKeys,
) -> Result<()> {
    init_encrypted_dir_inner(data_dir, conf_text, meta, keys, None)
}

fn init_encrypted_dir_inner(
    data_dir: &Path,
    conf_text: &str,
    meta: &VaultMeta,
    keys: &VaultKeys,
    #[cfg(test)] crash_at: Option<MigrationCrashPoint>,
    #[cfg(not(test))] _crash_at: Option<()>,
) -> Result<()> {
    reject_symlink(data_dir, "data directory")?;
    meta.verify_keys(keys)?;
    let key_alias = match meta.device_slot() {
        Some(Slot::Device { key_alias, .. }) => key_alias.clone(),
        _ => bail!("fresh encrypted vault initialization requires a Device slot in vault.meta"),
    };
    #[cfg(unix)]
    let _chat_lock_guard = acquire_profile_chat_lock(data_dir)?;

    let meta_path = data_dir.join(VAULT_META_FILE);
    let marker_path = data_dir.join(VAULT_MIGRATING_FILE);
    ensure!(
        !path_exists_no_symlink(&marker_path, VAULT_MIGRATING_FILE)?,
        "directory {} has an unrecovered .vault_migrating marker; call recover_pending_migration first",
        data_dir.display()
    );
    ensure!(
        !path_exists_no_symlink(&meta_path, VAULT_META_FILE)?,
        "directory {} already has vault.meta",
        data_dir.display()
    );
    for existing in [
        "node.key",
        "node.conf",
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
            !path_exists_no_symlink(&data_dir.join(existing), existing)?,
            "cannot initialize fresh encrypted vault: {existing} already exists"
        );
    }

    let key_tmp = data_dir.join("node.key.enc.tmp");
    let conf_tmp = data_dir.join("node.conf.enc.tmp");
    let marker = MigrationMarker {
        vault_id: keys.vault_id,
        key_alias,
    };
    write_private_atomic(&marker_path, &marker.encode()?)?;

    let stage_and_commit = (|| -> Result<()> {
        let node_key = NodeKey::generate();
        let seed = node_key.seed_zeroizing();
        let wrapped_key = NodeKey::wrap_seed(&seed, &keys.identity, &keys.vault_id)?;
        write_private_atomic(&key_tmp, &wrapped_key)?;
        write_private_atomic(&conf_tmp, conf_text.as_bytes())?;

        #[cfg(test)]
        if crash_at == Some(MigrationCrashPoint::BeforeCommit) {
            bail!("injected crash: BeforeCommit");
        }

        // Commit point: atomically publish `vault.meta`.
        meta.save(data_dir)?;

        #[cfg(test)]
        if crash_at == Some(MigrationCrashPoint::BeforeAnyRename) {
            bail!("injected crash: BeforeAnyRename");
        }

        finalize_migration_step6(data_dir)?;
        Ok(())
    })();

    if stage_and_commit.is_err()
        && matches!(
            path_exists_no_symlink(&meta_path, VAULT_META_FILE),
            Ok(false)
        )
    {
        #[cfg(test)]
        let keep_for_simulated_crash = crash_at == Some(MigrationCrashPoint::BeforeCommit);
        #[cfg(not(test))]
        let keep_for_simulated_crash = false;
        if !keep_for_simulated_crash {
            let _ = remove_file_if_exists(&conf_tmp);
            let _ = remove_file_if_exists(&key_tmp);
            let _ = remove_file_if_exists(&marker_path);
            let _ = sync_dir(data_dir);
        }
    }

    stage_and_commit
}

fn finalize_migration_step6(data_dir: &Path) -> Result<()> {
    let key_tmp = data_dir.join("node.key.enc.tmp");
    if path_exists_no_symlink(&key_tmp, "node.key.enc.tmp")? {
        fs::rename(&key_tmp, data_dir.join("node.key"))
            .context("replacing node.key with wrapped copy")?;
        sync_dir(data_dir)?;
    }

    let conf_tmp = data_dir.join("node.conf.enc.tmp");
    if path_exists_no_symlink(&conf_tmp, "node.conf.enc.tmp")? {
        fs::rename(&conf_tmp, data_dir.join("node.conf")).context("publishing staged node.conf")?;
        sync_dir(data_dir)?;
    }

    let marker = data_dir.join(VAULT_MIGRATING_FILE);
    remove_file_if_exists(&marker)?;
    sync_dir(data_dir)?;
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow::Error::new(e).context(format!("removing {}", path.display()))),
    }
}

// ---- Private file I/O helpers -------------------------------------------

fn create_private_empty(path: &Path) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    Ok(())
}

pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_private_atomic_with_sync_hook(path, bytes, || Ok(()))
}

fn write_private_atomic_with_sync_hook<F>(
    path: &Path,
    bytes: &[u8],
    post_rename_hook: F,
) -> Result<()>
where
    F: FnOnce() -> Result<()>,
{
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    reject_symlink(parent, "parent directory")?;
    fs::create_dir_all(parent)?;
    reject_symlink(parent, "parent directory")?;
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("vault");
    let mut rand_suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut rand_suffix);
    let tmp: PathBuf = parent.join(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        HEXLOWER.encode(&rand_suffix)
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    // Create the temp file before entering the cleanup closure so an
    // `AlreadyExists` collision never unlinks a pre-existing file.
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    let res = (|| -> Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        // Never leave a complete copy of the new metadata behind.
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming {} to {}", tmp.display(), path.display()));
    }
    post_rename_hook()?;
    sync_dir(parent)?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let d =
            File::open(dir).with_context(|| format!("opening dir {} for sync", dir.display()))?;
        d.sync_all()
            .with_context(|| format!("syncing dir {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_domain_separation_produces_distinct_deterministic_subkeys() {
        let mk = MasterKey::from_bytes([0x42u8; 32]);
        let vid1 = [0x01u8; 16];
        let vid2 = [0x02u8; 16];
        let k1 = mk.derive(vid1);
        let k1_again = mk.derive(vid1);
        let k2 = mk.derive(vid2);

        assert_eq!(*k1.identity, *k1_again.identity);
        assert_eq!(*k1.node_db, *k1_again.node_db);
        assert_eq!(*k1.chat_db, *k1_again.chat_db);
        assert_eq!(*k1.media, *k1_again.media);
        assert_eq!(k1.key_check, k1_again.key_check);

        // Every subkey is distinct from MK and every other subkey.
        let all = [
            *mk.as_bytes(),
            *k1.identity,
            *k1.node_db,
            *k1.chat_db,
            *k1.media,
            k1.key_check,
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j], "subkeys {i} and {j} collided");
            }
        }
        // Different vault_id salt yields completely different subkeys.
        assert_ne!(*k1.identity, *k2.identity);
        assert_ne!(k1.key_check, k2.key_check);
    }

    #[test]
    fn passcode_vault_roundtrip_tamper_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let (mut meta, mk, keys) = create_passcode_vault(
            "correct-horse-battery",
            PasscodeKind::Passphrase,
            VaultKdfParams::low_mem(),
        )
        .unwrap();
        meta.save(dir.path()).unwrap();

        let loaded = VaultMeta::load(dir.path()).unwrap();
        assert_eq!(loaded, meta);
        let (unwrapped, keys2) = loaded.unwrap_passcode("correct-horse-battery").unwrap();
        assert_eq!(unwrapped.as_bytes(), mk.as_bytes());
        assert_eq!(*keys2.node_db, *keys.node_db);

        // Wrong passcode fails cleanly.
        let wrong = loaded.unwrap_passcode("wrong-passcode").err().unwrap();
        assert!(wrong.is::<WrongPasscode>());
        let mut bad_check = loaded.clone();
        bad_check.key_check[0] ^= 1;
        let other = bad_check
            .unwrap_passcode("correct-horse-battery")
            .err()
            .unwrap();
        assert!(!other.is::<WrongPasscode>());
        assert!(loaded.unwrap_passcode("").is_err());

        // Tampering with header flags, KDF params, salt, or trailing bytes fails.
        let raw = meta.encode().unwrap();
        let mut bad_flags = raw.clone();
        bad_flags[9] = 0x01;
        assert!(VaultMeta::decode(&bad_flags).is_err());

        let mut trailing = raw.clone();
        trailing.push(0x00);
        assert!(VaultMeta::decode(&trailing).is_err());

        // KDF parameter tamper in Slot::Passcode fails AAD authentication on unwrap.
        let mut tampered_kdf = loaded.clone();
        if let Some(Slot::Passcode { kdf_params, .. }) = tampered_kdf.slots.first_mut() {
            kdf_params.t_cost += 1;
        }
        assert!(
            tampered_kdf
                .unwrap_passcode("correct-horse-battery")
                .is_err()
        );

        // Rotate passcode without changing MasterKey / derived DB keys.
        let new_slot = wrap_passcode_slot(
            &meta.vault_id,
            &mk,
            "123456",
            PasscodeKind::Pin,
            VaultKdfParams::low_mem(),
        )
        .unwrap();
        // Multi-byte Unicode shorter than 6 characters is refused even if >= 6 UTF-8 bytes.
        assert!(validate_new_passcode("你好", PasscodeKind::Passphrase).is_err());
        assert!(validate_new_passcode("你好世界朋友", PasscodeKind::Passphrase).is_ok());
        meta.lock_policy.passcode_kind = PasscodeKind::Pin;
        meta.slots = vec![new_slot];
        meta.save(dir.path()).unwrap();
        let rotated = VaultMeta::load(dir.path()).unwrap();
        assert!(rotated.unwrap_passcode("correct-horse-battery").is_err());
        let (_, keys3) = rotated.unwrap_passcode("123456").unwrap();
        assert_eq!(*keys3.node_db, *keys.node_db);
        assert_eq!(*keys3.chat_db, *keys.chat_db);
    }

    fn make_file_device_vault(root: &Path) -> (VaultMeta, MasterKey, VaultKeys, String) {
        let vault_id = generate_vault_id();
        let alias = device_alias(&vault_id);
        let kek = file_key_store::create(root, &alias).unwrap();
        let mk = MasterKey::generate();
        let slot =
            wrap_os_slot(&vault_id, &mk, SLOT_DEVICE, alias.clone(), Vec::new(), &kek).unwrap();
        let meta = VaultMeta::new(vault_id, &mk, LockPolicy::device_only(), vec![slot]).unwrap();
        let keys = mk.derive(vault_id);
        (meta, mk, keys, alias)
    }

    #[test]
    fn vault_meta_enforces_all_invariants() {
        let root = tempfile::tempdir().unwrap();
        let (device_meta, mk, _, alias) = make_file_device_vault(root.path());
        let passcode_slot = wrap_passcode_slot(
            &device_meta.vault_id,
            &mk,
            "secret-pass",
            PasscodeKind::Passphrase,
            VaultKdfParams::low_mem(),
        )
        .unwrap();
        let bio_kek = [0x5au8; 32];
        let bio_alias = biometric_alias(&device_meta.vault_id);
        let bio_blob = vec![0x33u8; 113];
        let bio_slot = wrap_os_slot(
            &device_meta.vault_id,
            &mk,
            SLOT_BIOMETRIC,
            bio_alias.clone(),
            bio_blob.clone(),
            &bio_kek,
        )
        .unwrap();

        // v1 header is explicitly refused with the development-build message.
        let mut v1_bytes = device_meta.encode().unwrap();
        v1_bytes[8] = VAULT_VERSION_V1;
        let v1_err = VaultMeta::decode(&v1_bytes).unwrap_err();
        assert!(
            format!("{v1_err:#}").contains("development build is not supported"),
            "expected explicit v1 refusal, got: {v1_err:#}"
        );

        // Device slot unwraps with its file key; wrong key fails.
        let loaded_kek = file_key_store::open(root.path(), &alias).unwrap();
        let (unwrapped, _) = device_meta
            .unwrap_os_slot(SLOT_DEVICE, &loaded_kek)
            .unwrap();
        assert_eq!(unwrapped.as_bytes(), mk.as_bytes());
        assert!(device_meta.unwrap_os_slot(SLOT_DEVICE, &[0u8; 32]).is_err());

        // Device + Passcode coexistence refused.
        let mut both = device_meta.clone();
        both.slots.push(passcode_slot.clone());
        assert!(both.validate().is_err());

        // Biometric without Passcode refused.
        let mut bio_only = device_meta.clone();
        bio_only.slots = vec![bio_slot.clone()];
        bio_only.lock_policy.passcode_kind = PasscodeKind::Passphrase;
        assert!(bio_only.validate().is_err());

        // Passcode + Biometric accepted and unwraps with bio_kek; os_blob tamper fails AAD.
        let mut valid_combo = device_meta.clone();
        valid_combo.lock_policy.passcode_kind = PasscodeKind::Passphrase;
        valid_combo.slots = vec![passcode_slot.clone(), bio_slot];
        assert!(valid_combo.validate().is_ok());
        let encoded = valid_combo.encode().unwrap();
        let decoded = VaultMeta::decode(&encoded).unwrap();
        assert_eq!(decoded, valid_combo);
        let (bio_mk, _) = decoded.unwrap_os_slot(SLOT_BIOMETRIC, &bio_kek).unwrap();
        assert_eq!(bio_mk.as_bytes(), mk.as_bytes());

        let mut tampered_blob = decoded.clone();
        if let Some(Slot::Biometric { os_blob, .. }) = tampered_blob.slots.get_mut(1) {
            os_blob[0] ^= 0xff;
        }
        assert!(
            tampered_blob
                .unwrap_os_slot(SLOT_BIOMETRIC, &bio_kek)
                .is_err()
        );

        // os_blob > 256 bytes rejected.
        let mut oversized = valid_combo.clone();
        if let Some(Slot::Biometric { os_blob, .. }) = oversized.slots.get_mut(1) {
            *os_blob = vec![0u8; MAX_OS_BLOB_BYTES + 1];
        }
        assert!(oversized.validate().is_err());

        // timeout_s < 60 rejected; >= 60 accepted.
        for bad_t in [0u32, 1, 59] {
            let mut m = valid_combo.clone();
            m.lock_policy.timeout_s = bad_t;
            assert!(m.validate().is_err(), "timeout_s={bad_t} must be rejected");
        }
        for ok_t in [60u32, 300, 3600] {
            let mut m = valid_combo.clone();
            m.lock_policy.timeout_s = ok_t;
            assert!(m.validate().is_ok(), "timeout_s={ok_t} must be accepted");
        }

        // wipe_after_failures bounds: 0, 2, 101 rejected; 3 and 100 accepted.
        for bad in [0u8, 1, 2, 101, 255] {
            let mut m = valid_combo.clone();
            m.lock_policy.wipe_after_failures = Some(bad);
            assert!(m.validate().is_err(), "wipe={bad} must be rejected");
        }
        for ok in [3u8, 10, 100] {
            let mut m = valid_combo.clone();
            m.lock_policy.wipe_after_failures = Some(ok);
            assert!(m.validate().is_ok(), "wipe={ok} must be accepted");
        }

        // Bad key_alias refused (path traversal, missing random suffix, wrong kind).
        for bad in [
            "../evil".to_owned(),
            format!(
                "tycus.vault.{}.device",
                HEXLOWER.encode(&device_meta.vault_id)
            ),
            format!(
                "tycus.vault.{}.bio.0123456789abcdef",
                HEXLOWER.encode(&device_meta.vault_id)
            ),
            format!(
                "tycus.vault.{}.device.0123456789ABCDEF",
                HEXLOWER.encode(&device_meta.vault_id)
            ),
        ] {
            let mut bad_alias = device_meta.clone();
            if let Slot::Device { key_alias, .. } = &mut bad_alias.slots[0] {
                *key_alias = bad.clone();
            }
            assert!(
                bad_alias.validate().is_err(),
                "alias {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn file_key_store_is_create_only_and_validates_aliases() {
        let root = tempfile::tempdir().unwrap();
        let vid = generate_vault_id();
        let alias = device_alias(&vid);

        let k1 = file_key_store::create(root.path(), &alias).unwrap();
        // Create-only: recreating the same alias must fail without modifying the file.
        assert!(file_key_store::create(root.path(), &alias).is_err());
        let opened = file_key_store::open(root.path(), &alias).unwrap();
        assert_eq!(*opened, *k1);

        // Path traversal / malformed aliases rejected.
        assert!(file_key_store::create(root.path(), "../escape").is_err());
        assert!(file_key_store::open(root.path(), "../escape").is_err());
        assert!(file_key_store::delete(root.path(), "../escape").is_err());

        // Delete removes key; deleting again is idempotent; open after delete fails.
        file_key_store::delete(root.path(), &alias).unwrap();
        file_key_store::delete(root.path(), &alias).unwrap();
        assert!(file_key_store::open(root.path(), &alias).is_err());
    }

    #[test]
    fn backoff_schedule_clock_clamp_corrupt_recovery_and_opt_in_wipe() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = 1_700_000_000i64;

        // Attempts 1..=5 have 0s delay, 6=30s, 7=60s, 8=300s, 9=900s, 10=WipeRequired.
        let expected_delays = [0, 0, 0, 0, 0, 30, 60, 300, 900];
        for (i, &exp) in expected_delays.iter().enumerate() {
            let res = VaultBackoff::record_failure_at(dir.path(), t0, Some(10)).unwrap();
            assert_eq!(
                res,
                FailureOutcome::Cooldown {
                    consecutive_failures: (i + 1) as u32,
                    delay_s: exp,
                    locked_until_unix_s: t0 + exp as i64,
                }
            );
        }

        // Wall-clock rollback: remaining lockout is clamped to <= 900s AND persisted
        // so advancing 900s later expires cleanly instead of rolling indefinitely (C1).
        let rolled_back = t0 - 100_000;
        let loaded_rollback = VaultBackoff::load_at(dir.path(), rolled_back);
        assert_eq!(
            loaded_rollback.remaining_lockout_s(rolled_back),
            MAX_BACKOFF_SECS as u64
        );
        let after_cooldown = VaultBackoff::load_at(dir.path(), rolled_back + MAX_BACKOFF_SECS);
        assert_eq!(
            after_cooldown.remaining_lockout_s(rolled_back + MAX_BACKOFF_SECS),
            0
        );

        // 10th consecutive failure triggers WipeRequired.
        let res10 = VaultBackoff::record_failure_at(dir.path(), t0, Some(10)).unwrap();
        assert_eq!(
            res10,
            FailureOutcome::WipeRequired {
                consecutive_failures: 10
            }
        );

        // Corrupt vault.backoff resets conservatively to (1, now + 30).
        fs::write(dir.path().join(VAULT_BACKOFF_FILE), b"corrupt-cbor").unwrap();
        let recovered = VaultBackoff::load_at(dir.path(), t0);
        assert_eq!(recovered.consecutive_failures, 1);
        assert_eq!(recovered.remaining_lockout_s(t0), 30);

        // Reset removes vault.backoff.
        VaultBackoff::reset(dir.path()).unwrap();
        assert_eq!(
            VaultBackoff::load_at(dir.path(), t0).consecutive_failures,
            0
        );
    }

    #[test]
    fn wipe_data_dir_deletes_os_keys_and_all_artifacts() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("profile");
        fs::create_dir_all(&dir).unwrap();
        let (meta, _, _, _) = make_file_device_vault(root.path());
        meta.save(&dir).unwrap();
        fs::write(dir.join("node.key"), b"dummy").unwrap();
        fs::write(dir.join("node.db"), b"dummy").unwrap();
        fs::write(dir.join("chat.db"), b"dummy").unwrap();
        fs::create_dir_all(dir.join("media_cache/blobs")).unwrap();
        fs::write(dir.join("media_cache/blobs/aa.enc"), b"dummy").unwrap();

        let mut deleted_vid = None;
        wipe_data_dir(&dir, |m| deleted_vid = Some(m.vault_id)).unwrap();
        assert_eq!(deleted_vid, Some(meta.vault_id));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[test]
    fn migration_marker_rejects_bad_alias() {
        let vid = generate_vault_id();
        let other_vid = generate_vault_id();

        for alias in [
            device_alias(&other_vid),
            biometric_alias(&vid),
            "../evil".to_owned(),
            format!("tycus.vault.{}.device", HEXLOWER.encode(&vid)),
        ] {
            let mut raw = Vec::new();
            let mut e = Encoder::new(&mut raw);
            e.map(2).unwrap();
            e.u8(0).unwrap().bytes(&vid).unwrap();
            e.u8(1).unwrap().str(&alias).unwrap();
            assert!(
                MigrationMarker::decode(&raw).is_err(),
                "marker ({alias:?}) must be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn init_encrypted_dir_enforces_chat_lock() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("p1");
        fs::create_dir_all(&dir).unwrap();
        let conf = "version 1\nname alice\ninterface quic0 quic [::]:0\n";
        let (meta, _, keys, _) = make_file_device_vault(root.path());

        let lock = acquire_profile_chat_lock(&dir).unwrap();
        assert!(init_encrypted_dir(&dir, conf, &meta, &keys).is_err());
        assert!(!dir.join(VAULT_MIGRATING_FILE).exists());
        assert!(!dir.join(VAULT_META_FILE).exists());
        drop(lock);

        fs::remove_file(dir.join("chat.lock")).unwrap();
        init_encrypted_dir(&dir, conf, &meta, &keys).unwrap();
        assert!(dir.join("chat.lock").exists());
        assert!(dir.join(VAULT_META_FILE).exists());
    }

    #[test]
    fn init_encrypted_dir_recovers_from_pre_and_post_commit_crashes() {
        let conf = "version 2\nname alice\ninterface quic0 quic [::]:0\n";

        // 1. Pre-commit crash (SIGKILL after staging .enc.tmp, before vault.meta):
        //    recovery cleans staged files & marker, leaves file key intact, allowing clean retry.
        {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join("p1");
            fs::create_dir_all(&dir).unwrap();
            let (meta1, _, keys1, alias1) = make_file_device_vault(root.path());
            assert!(
                init_encrypted_dir_inner(
                    &dir,
                    conf,
                    &meta1,
                    &keys1,
                    Some(MigrationCrashPoint::BeforeCommit),
                )
                .is_err()
            );
            assert!(dir.join(VAULT_MIGRATING_FILE).exists());
            assert!(dir.join("node.key.enc.tmp").exists());
            assert!(dir.join("node.conf.enc.tmp").exists());
            assert!(!dir.join(VAULT_META_FILE).exists());
            assert!(!dir.join("node.key").exists());
            assert!(!dir.join("node.conf").exists());

            let rec = recover_pending_migration(&dir).unwrap();
            assert_eq!(rec, MigrationRecovery::RolledBackPreCommit);
            // Key lifecycle rules (spec/vault.md §3): the file key is left
            // untouched on pre-commit recovery.
            assert!(file_key_store::open(root.path(), &alias1).is_ok());
            assert!(!dir.join(VAULT_MIGRATING_FILE).exists());
            assert!(!dir.join("node.key.enc.tmp").exists());
            assert!(!dir.join("node.conf.enc.tmp").exists());

            // Retry fresh init cleanly with a fresh alias.
            let (meta2, _, keys2, _) = make_file_device_vault(root.path());
            init_encrypted_dir(&dir, conf, &meta2, &keys2).unwrap();
            assert!(dir.join(VAULT_META_FILE).is_file());
            assert!(dir.join("node.conf").is_file());
            assert!(NodeKey::is_encrypted_key_file(&dir.join("node.key")).unwrap());
            NodeKey::load_encrypted(&dir.join("node.key"), &keys2.identity, &keys2.vault_id)
                .unwrap();
        }

        // 2. Post-commit crash (SIGKILL after vault.meta commits, before renames):
        //    recovery finalizes node.key + node.conf idempotently.
        {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join("p1");
            fs::create_dir_all(&dir).unwrap();
            let (meta, _, keys, alias) = make_file_device_vault(root.path());
            assert!(
                init_encrypted_dir_inner(
                    &dir,
                    conf,
                    &meta,
                    &keys,
                    Some(MigrationCrashPoint::BeforeAnyRename),
                )
                .is_err()
            );
            assert!(dir.join(VAULT_MIGRATING_FILE).exists());
            assert!(dir.join(VAULT_META_FILE).exists());
            assert!(!dir.join("node.key").exists());
            assert!(!dir.join("node.conf").exists());

            let rec = recover_pending_migration(&dir).unwrap();
            assert_eq!(rec, MigrationRecovery::FinalizedPostCommit);
            assert!(file_key_store::open(root.path(), &alias).is_ok());
            assert!(!dir.join(VAULT_MIGRATING_FILE).exists());
            assert!(dir.join("node.conf").is_file());
            NodeKey::load_encrypted(&dir.join("node.key"), &keys.identity, &keys.vault_id).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_rejected_and_wipe_callback_runs_after_meta_removal() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        let link_dir = tmp.path().join("link");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&link_dir).unwrap();

        let mk = MasterKey::generate();
        let vid = generate_vault_id();
        let kek = Zeroizing::new([0x55u8; 32]);
        let alias = device_alias(&vid);
        let slot = wrap_os_slot(&vid, &mk, SLOT_DEVICE, alias, Vec::new(), &kek).unwrap();
        let meta = VaultMeta::new(vid, &mk, LockPolicy::device_only(), vec![slot]).unwrap();
        meta.save(&real_dir).unwrap();

        // Symlinked vault.meta is refused by VaultMeta::load.
        symlink(
            real_dir.join(VAULT_META_FILE),
            link_dir.join(VAULT_META_FILE),
        )
        .unwrap();
        assert!(VaultMeta::load(&link_dir).is_err());

        // Dangling symlink at vault.backoff triggers conservative (1, now + 30) reset, not (0, 0).
        let bo_dir = tmp.path().join("bo");
        fs::create_dir_all(&bo_dir).unwrap();
        symlink(bo_dir.join("nonexistent"), bo_dir.join(VAULT_BACKOFF_FILE)).unwrap();
        let b = VaultBackoff::load_at(&bo_dir, 1_000);
        assert_eq!(b.consecutive_failures, 1);
        assert_eq!(b.remaining_lockout_s(1_000), 30);

        // Subsequent failure does not shorten the active 30 s corrupt-file cooldown to 0 s.
        let out = VaultBackoff::record_failure_at(&bo_dir, 1_000, None).unwrap();
        match out {
            FailureOutcome::Cooldown {
                consecutive_failures,
                delay_s,
                ..
            } => {
                assert_eq!(consecutive_failures, 2);
                assert_eq!(delay_s, 30);
            }
            _ => panic!("expected Cooldown"),
        }

        // LockPolicy timeout_s must not exceed MAX_TIMEOUT_S (86_400 s).
        let bad_policy = LockPolicy {
            timeout_s: MAX_TIMEOUT_S + 1,
            hide_in_switcher: false,
            passcode_kind: PasscodeKind::None,
            wipe_after_failures: None,
        };
        assert!(bad_policy.validate().is_err());

        // wipe_data_dir only invokes callback after vault.meta is removed.
        let mut meta_gone_when_called = false;
        wipe_data_dir(&real_dir, |_| {
            meta_gone_when_called = !real_dir.join(VAULT_META_FILE).exists();
        })
        .unwrap();
        assert!(meta_gone_when_called);
    }
}
