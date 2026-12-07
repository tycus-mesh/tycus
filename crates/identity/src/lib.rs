//! Node identity for real nodes.
//!
//! - One persistent Ed25519 key per node; `NodeId` = SHA-256("node-id" ||
//!   public key) truncated to 16 bytes.
//! - Real signatures for capabilities, revocations and publisher source
//!   signatures (the simulator models these by size only).
//! - Mutual TLS for QUIC: each node presents a self-signed Ed25519 X.509
//!   certificate made from its node key; both sides verify the handshake
//!   signature, which proves the peer's key (its `NodeId`). No CA is
//!   involved; the network admits a peer by its credentials.

use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use ed25519_dalek::pkcs8::EncodePrivateKey as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

mod pq_kx;
pub mod tls;

pub const NODE_ID_LEN: usize = 16;
pub type NodeIdBytes = [u8; NODE_ID_LEN];

/// 8-byte ASCII magic prefix for an encrypted `node.key` envelope (spec/vault.md §4.1).
pub const ENCRYPTED_KEY_MAGIC: &[u8; 8] = b"TYCUSKEY";
/// Format version for an encrypted `node.key` envelope.
pub const ENCRYPTED_KEY_VERSION: u8 = 0x01;
/// Exact byte length of an encrypted `node.key` envelope:
/// 8 (magic) + 1 (version) + 3 (reserved) + 12 (nonce) + 48 (seed + Poly1305 tag).
pub const ENCRYPTED_KEY_LEN: usize = 72;

/// `NodeId` of an Ed25519 public key.
pub fn node_id_of(public: &[u8; 32]) -> NodeIdBytes {
    let d = Sha256::new()
        .chain_update(b"node-id")
        .chain_update(public)
        .finalize();
    d[..NODE_ID_LEN].try_into().expect("16 of 32 bytes")
}

/// Verify an Ed25519 signature by `public` over `msg`, strictly
/// (spec/net.md, Conventions): S must be below the group order, and
/// neither the key nor R may be of small order.
pub fn verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(public)
        .is_ok_and(|k| k.verify_strict(msg, &Signature::from_bytes(sig)).is_ok())
}

/// A node's long-term key.
pub struct NodeKey {
    signing: SigningKey,
}

impl NodeKey {
    pub fn generate() -> Self {
        let mut rng = rand_core06::OsRng;
        Self {
            signing: SigningKey::generate(&mut rng),
        }
    }

    pub fn from_secret(mut secret: [u8; 32]) -> Self {
        let out = Self::from_secret_ref(&secret);
        zeroize::Zeroize::zeroize(&mut secret);
        out
    }

    /// Construct from a borrowed 32-byte seed without copying onto an unzeroized stack slot.
    pub fn from_secret_ref(secret: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(secret),
        }
    }

    /// Read the key file at `path` through one descriptor, so nothing can
    /// be swapped between the checks and the read. On Unix a symlink is
    /// refused and a FIFO does not block the open (`O_NOFOLLOW |
    /// O_NONBLOCK`). The file must be regular and, with `require_private`,
    /// closed to group and others. At most one byte more than the longest
    /// key file is read; callers check the exact length. `None`: no file.
    fn read_key_file(path: &Path, require_private: bool) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let f = match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!("opening {}", path.display())));
            }
        };
        let meta = f
            .metadata()
            .with_context(|| format!("stat {}", path.display()))?;
        ensure!(
            meta.is_file(),
            "node key {} is not a regular file",
            path.display()
        );
        #[cfg(unix)]
        if require_private {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                bail!(
                    "node key {} is readable by others ({mode:o})",
                    path.display()
                );
            }
        }
        #[cfg(not(unix))]
        let _ = require_private;
        let max = ENCRYPTED_KEY_LEN + 1;
        let mut bytes = Zeroizing::new(Vec::with_capacity(max));
        f.take(max as u64)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {}", path.display()))?;
        Ok(Some(bytes))
    }

    /// The node id of the unencrypted key at `path`. `None`: no file, or
    /// not a 32-byte key (an encrypted one, say).
    pub fn read_plaintext_node_id(path: &Path) -> Result<Option<NodeIdBytes>> {
        let Some(bytes) = Self::read_key_file(path, false)? else {
            return Ok(None);
        };
        let Ok(secret) = <&[u8; 32]>::try_from(bytes.as_slice()) else {
            return Ok(None);
        };
        Ok(Some(Self::from_secret_ref(secret).node_id()))
    }

    /// Load the unencrypted key at `path`, or create one there (mode 0600) if absent.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if let Some(bytes) = Self::read_key_file(path, true)? {
            if bytes.len() == ENCRYPTED_KEY_LEN && bytes.starts_with(ENCRYPTED_KEY_MAGIC) {
                bail!(
                    "node key {} is encrypted; unlock the local vault first",
                    path.display()
                );
            }
            ensure!(bytes.len() == 32, "node key must be 32 bytes");
            let mut secret = Zeroizing::new([0u8; 32]);
            secret.copy_from_slice(&bytes);
            return Ok(Self::from_secret_ref(&secret));
        }
        let key = Self::generate();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        let seed = key.seed_zeroizing();
        f.write_all(seed.as_ref())?;
        f.sync_all()?;
        Ok(key)
    }

    /// Returns `true` if `path` exists and starts with the encrypted `TYCUSKEY` envelope.
    pub fn is_encrypted_key_file(path: &Path) -> Result<bool> {
        Ok(Self::read_key_file(path, false)?.is_some_and(|bytes| {
            bytes.len() == ENCRYPTED_KEY_LEN && bytes.starts_with(ENCRYPTED_KEY_MAGIC)
        }))
    }

    /// Wrap a 32-byte Ed25519 seed into the 72-byte `TYCUSKEY` AEAD envelope (spec/vault.md §4.1).
    #[cfg(feature = "at-rest")]
    pub fn wrap_seed(
        seed: &[u8; 32],
        k_identity: &[u8; 32],
        vault_id: &[u8; 16],
    ) -> Result<[u8; ENCRYPTED_KEY_LEN]> {
        use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};
        use rand_core06::RngCore as _;

        let mut out = [0u8; ENCRYPTED_KEY_LEN];
        out[0..8].copy_from_slice(ENCRYPTED_KEY_MAGIC);
        out[8] = ENCRYPTED_KEY_VERSION;
        // out[9..12] reserved = [0, 0, 0]
        let mut nonce_bytes = [0u8; 12];
        rand_core06::OsRng.fill_bytes(&mut nonce_bytes);
        out[12..24].copy_from_slice(&nonce_bytes);

        let mut aad = [0u8; 28];
        aad[0..12].copy_from_slice(&out[0..12]);
        aad[12..28].copy_from_slice(vault_id);

        let cipher = ChaCha20Poly1305::new(k_identity.into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: seed.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypting node key failed"))?;
        ensure!(ct.len() == 48, "unexpected encrypted node key length");
        out[24..72].copy_from_slice(&ct);
        Ok(out)
    }

    /// Unwrap a 72-byte `TYCUSKEY` AEAD envelope into a zeroizing 32-byte seed (spec/vault.md §4.1).
    #[cfg(feature = "at-rest")]
    pub fn unwrap_seed(
        bytes: &[u8],
        k_identity: &[u8; 32],
        vault_id: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>> {
        use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};

        ensure!(
            bytes.len() == ENCRYPTED_KEY_LEN,
            "encrypted node key must be {ENCRYPTED_KEY_LEN} bytes (got {})",
            bytes.len()
        );
        ensure!(
            &bytes[0..8] == ENCRYPTED_KEY_MAGIC,
            "not an encrypted node key (bad magic)"
        );
        ensure!(
            bytes[8] == ENCRYPTED_KEY_VERSION,
            "unsupported encrypted node key version {}",
            bytes[8]
        );
        ensure!(
            bytes[9..12] == [0, 0, 0],
            "encrypted node key has non-zero reserved bytes"
        );

        let mut aad = [0u8; 28];
        aad[0..12].copy_from_slice(&bytes[0..12]);
        aad[12..28].copy_from_slice(vault_id);

        let cipher = ChaCha20Poly1305::new(k_identity.into());
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&bytes[12..24]),
                    Payload {
                        msg: &bytes[24..72],
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    anyhow::anyhow!("decrypting node key failed (wrong key or tampered)")
                })?,
        );
        ensure!(pt.len() == 32, "decrypted node key must be 32 bytes");
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&pt);
        Ok(seed)
    }

    /// Atomically write this key encrypted under `(k_identity, vault_id)` to `path` (mode 0600).
    #[cfg(feature = "at-rest")]
    pub fn save_encrypted(
        &self,
        path: &Path,
        k_identity: &[u8; 32],
        vault_id: &[u8; 16],
    ) -> Result<()> {
        let seed = self.seed_zeroizing();
        let env = Self::wrap_seed(&seed, k_identity, vault_id)?;
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            fs::create_dir_all(dir)?;
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("node.key");
        let mut rand_suffix = [0u8; 8];
        rand_core06::RngCore::fill_bytes(&mut rand_core06::OsRng, &mut rand_suffix);
        let suffix: String = rand_suffix.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = parent.join(format!(".{name}.tmp.{}.{suffix}", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let write_res = (|| -> Result<()> {
            let mut f = opts
                .open(&tmp)
                .with_context(|| format!("creating {}", tmp.display()))?;
            f.write_all(&env)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        fs::rename(&tmp, path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
        #[cfg(unix)]
        if let Ok(d) = fs::File::open(parent) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    /// Load an encrypted `node.key` from `path` using `(k_identity, vault_id)`.
    #[cfg(feature = "at-rest")]
    pub fn load_encrypted(path: &Path, k_identity: &[u8; 32], vault_id: &[u8; 16]) -> Result<Self> {
        let bytes = Self::read_key_file(path, true)?.ok_or_else(|| {
            anyhow::Error::new(std::io::Error::from(ErrorKind::NotFound))
                .context(format!("opening {}", path.display()))
        })?;
        ensure!(
            bytes.len() == ENCRYPTED_KEY_LEN,
            "encrypted node key {} must be a {ENCRYPTED_KEY_LEN}-byte regular file",
            path.display()
        );
        let seed = Self::unwrap_seed(&bytes, k_identity, vault_id)?;
        Ok(Self::from_secret_ref(&seed))
    }

    /// Load an encrypted `node.key` at `path`, or create and encrypt one there if absent.
    #[cfg(feature = "at-rest")]
    pub fn load_or_create_encrypted(
        path: &Path,
        k_identity: &[u8; 32],
        vault_id: &[u8; 16],
    ) -> Result<Self> {
        if path.exists() {
            return Self::load_encrypted(path, k_identity, vault_id);
        }
        let key = Self::generate();
        key.save_encrypted(path, k_identity, vault_id)?;
        Ok(key)
    }

    pub fn public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn node_id(&self) -> NodeIdBytes {
        node_id_of(&self.public())
    }

    /// The Ed25519 seed (the key file's contents): what a radio link's
    /// pair keys are computed from (spec/link.md, Pair key).
    pub fn seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// Zeroizing copy of the Ed25519 seed.
    pub fn seed_zeroizing(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }

    /// PKCS#8 DER of the private key (for the TLS certificate).
    pub(crate) fn pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(
            self.signing.to_pkcs8_der()?.as_bytes().to_vec(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_ids() {
        let k = NodeKey::generate();
        let sig = k.sign(b"hello");
        assert!(verify(&k.public(), b"hello", &sig));
        assert!(!verify(&k.public(), b"hellp", &sig));
        let other = NodeKey::generate();
        assert_ne!(k.node_id(), other.node_id());
        assert_eq!(k.node_id(), node_id_of(&k.public()));
    }

    /// The group order L, little-endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    /// The identity point, which has small order.
    const IDENTITY: [u8; 32] = {
        let mut p = [0; 32];
        p[0] = 1;
        p
    };

    #[test]
    fn s_not_below_the_order_is_refused() {
        let k = NodeKey::generate();
        let mut sig = k.sign(b"hello");
        let mut carry = 0u16;
        for (s, l) in sig[32..].iter_mut().zip(L) {
            let t = u16::from(*s) + u16::from(l) + carry;
            *s = t as u8;
            carry = t >> 8;
        }
        assert!(!verify(&k.public(), b"hello", &sig));
    }

    #[test]
    fn small_order_key_is_refused() {
        // With A the identity, [S]B = R holds for any message when R = [a]B
        // and S = a.
        let r = SigningKey::generate(&mut rand_core06::OsRng);
        let mut sig = [0; 64];
        sig[..32].copy_from_slice(r.verifying_key().as_bytes());
        sig[32..].copy_from_slice(&r.to_scalar().to_bytes());
        let a = VerifyingKey::from_bytes(&IDENTITY).unwrap();
        assert!(
            ed25519_dalek::Verifier::verify(&a, b"hello", &Signature::from_bytes(&sig)).is_ok(),
            "the permissive equation holds"
        );
        assert!(!verify(&IDENTITY, b"hello", &sig));
    }

    #[test]
    fn small_order_r_is_refused() {
        // With R the identity, [S]B = [k]A holds when S = k·a.
        use sha2::Sha512;
        let k = SigningKey::generate(&mut rand_core06::OsRng);
        let a = k.verifying_key();
        let h = curve25519_dalek::Scalar::from_hash(
            Sha512::new()
                .chain_update(IDENTITY)
                .chain_update(a.as_bytes())
                .chain_update(b"hello"),
        );
        let mut sig = [0; 64];
        sig[..32].copy_from_slice(&IDENTITY);
        sig[32..].copy_from_slice(&(h * k.to_scalar()).to_bytes());
        assert!(
            ed25519_dalek::Verifier::verify(&a, b"hello", &Signature::from_bytes(&sig)).is_ok(),
            "the permissive equation holds"
        );
        assert!(!verify(a.as_bytes(), b"hello", &sig));
    }

    #[test]
    fn key_persists_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key");
        let a = NodeKey::load_or_create(&path).unwrap();
        let b = NodeKey::load_or_create(&path).unwrap();
        assert_eq!(a.node_id(), b.node_id());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                NodeKey::load_or_create(&path).is_err(),
                "world-readable key refused"
            );
        }
    }

    #[cfg(feature = "at-rest")]
    #[test]
    fn encrypted_key_roundtrips_and_rejects_wrong_key_aad_tamper_and_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key");
        let k_id = [0x42u8; 32];
        let wrong_k = [0x99u8; 32];
        let vault_id = [0x11u8; 16];
        let wrong_vid = [0x22u8; 16];

        let orig = NodeKey::load_or_create_encrypted(&path, &k_id, &vault_id).unwrap();
        assert!(NodeKey::is_encrypted_key_file(&path).unwrap());
        let raw = fs::read(&path).unwrap();
        assert_eq!(raw.len(), ENCRYPTED_KEY_LEN);
        assert!(raw.starts_with(ENCRYPTED_KEY_MAGIC));
        assert!(
            !raw.windows(32).any(|w| w == orig.seed()),
            "encrypted node.key must not contain plaintext seed"
        );

        let loaded = NodeKey::load_encrypted(&path, &k_id, &vault_id).unwrap();
        assert_eq!(loaded.node_id(), orig.node_id());
        assert_eq!(loaded.seed(), orig.seed());

        // Plaintext loader refuses encrypted key with clear message.
        let err = NodeKey::load_or_create(&path)
            .err()
            .expect("plaintext loader must refuse encrypted key");
        assert!(
            format!("{err:#}").contains("encrypted"),
            "unexpected error: {err:#}"
        );

        // Wrong key and wrong vault_id AAD both fail.
        assert!(NodeKey::load_encrypted(&path, &wrong_k, &vault_id).is_err());
        assert!(NodeKey::load_encrypted(&path, &k_id, &wrong_vid).is_err());

        // Tampering with reserved bytes, version, nonce, or ciphertext fails.
        for (idx, label) in [(8, "version"), (9, "reserved"), (12, "nonce"), (30, "ct")] {
            let mut bad = raw.clone();
            bad[idx] ^= 0x01;
            assert!(
                NodeKey::unwrap_seed(&bad, &k_id, &vault_id).is_err(),
                "tampering {label} must fail"
            );
        }

        // Plaintext 32-byte key is refused by encrypted loader.
        let plain_path = dir.path().join("plain.key");
        let _ = NodeKey::load_or_create(&plain_path).unwrap();
        assert!(!NodeKey::is_encrypted_key_file(&plain_path).unwrap());
        assert!(NodeKey::load_encrypted(&plain_path, &k_id, &vault_id).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(NodeKey::load_encrypted(&path, &k_id, &vault_id).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn key_files_are_read_without_following_links_or_blocking_on_fifos() {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.key");
        let key = NodeKey::load_or_create(&real).unwrap();
        assert_eq!(
            NodeKey::read_plaintext_node_id(&real).unwrap(),
            Some(key.node_id())
        );
        assert_eq!(
            NodeKey::read_plaintext_node_id(&dir.path().join("absent.key")).unwrap(),
            None
        );

        // A link to a real key, and a dangling one.
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let dangling = dir.path().join("dangling.key");
        std::os::unix::fs::symlink(dir.path().join("missing.key"), &dangling).unwrap();
        // A FIFO with no writer: an open without O_NONBLOCK would hang here.
        let fifo = dir.path().join("fifo.key");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        for bad in [&link, &dangling, &fifo] {
            assert!(NodeKey::load_or_create(bad).is_err(), "{bad:?}");
            assert!(NodeKey::is_encrypted_key_file(bad).is_err(), "{bad:?}");
            assert!(NodeKey::read_plaintext_node_id(bad).is_err(), "{bad:?}");
            #[cfg(feature = "at-rest")]
            assert!(
                NodeKey::load_encrypted(bad, &[0x11; 32], &[0x22; 16]).is_err(),
                "{bad:?}"
            );
        }
        // Refusing the dangling link created nothing behind it.
        assert!(!dir.path().join("missing.key").exists());
    }
}
