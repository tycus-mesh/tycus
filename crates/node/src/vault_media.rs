//! Encrypted local media cache (`TYCUSMED` v1, spec/vault.md §4.3).
//!
//! Each cached blob under `<data>/media_cache/blobs/` is stored at
//! `v2-<cache_digest_hex>.enc` (mode `0600`) with a 36-byte header followed by
//! 64 KiB ChaCha20-Poly1305 STREAM chunks:
//!
//! - `0..8`:   `magic` (`TYCUSMED`)
//! - `8`:      `version` (`0x01`)
//! - `9`:      `mime_code` (`0..=6`)
//! - `10..12`: `reserved` (`0x00 0x00`)
//! - `12..20`: `plaintext_len` (`u64` BE, `1..=33_554_432`)
//! - `20..36`: `salt` (16 random bytes)
//!
//! Per-entry key:
//! `K_blob = HKDF-SHA256(K_media, salt = header.salt, info = "tycus-media-cache-v2" || cache_digest)`
//!
//! Every reader validates `file_len == 36 + plaintext_len + 16 * ceil(plaintext_len / 65536)`
//! before decrypting any chunk (including partial Range seeks).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rand::RngCore as _;
use sha2::Sha256;
use zeroize::Zeroizing;

/// 8-byte ASCII magic prefix for encrypted cached media files (spec/vault.md §4.3).
pub const MEDIA_MAGIC: &[u8; 8] = b"TYCUSMED";
/// Supported encrypted media cache format version.
pub const MEDIA_VERSION: u8 = 0x01;
/// Fixed header size in bytes.
pub const MEDIA_HEADER_LEN: usize = 36;
/// Plaintext chunk size for STREAM encryption (64 KiB).
pub const MEDIA_CHUNK_PLAIN_LEN: usize = 65_536;
/// Poly1305 tag size appended to every encrypted chunk.
pub const MEDIA_AEAD_TAG_LEN: usize = 16;
/// Ciphertext chunk size for non-final 64 KiB chunks.
pub const MEDIA_CHUNK_CIPHER_LEN: usize = MEDIA_CHUNK_PLAIN_LEN + MEDIA_AEAD_TAG_LEN;
/// Maximum permitted plaintext media size (32 MiB, spec/vault.md §4.3).
pub const MAX_MEDIA_PLAINTEXT_LEN: u64 = 33_554_432;

const INFO_MEDIA_CACHE_PREFIX: &[u8] = b"tycus-media-cache-v2";

/// Map a MIME string to its v1 header code (spec/vault.md §4.3).
pub fn mime_to_code(mime: &str) -> u8 {
    let base = mime.split(';').next().unwrap_or(mime);
    match base.trim().to_ascii_lowercase().as_str() {
        "image/jpeg" | "image/jpg" => 1,
        "image/webp" => 2,
        "image/png" => 3,
        "image/gif" => 4,
        "audio/ogg" => 5,
        "video/mp4" => 6,
        _ => 0,
    }
}

/// Map a v1 header MIME code back to its canonical MIME type; refuses unknown codes.
pub fn code_to_mime(code: u8) -> Result<&'static str> {
    match code {
        0 => Ok("application/octet-stream"),
        1 => Ok("image/jpeg"),
        2 => Ok("image/webp"),
        3 => Ok("image/png"),
        4 => Ok("image/gif"),
        5 => Ok("audio/ogg"),
        6 => Ok("video/mp4"),
        other => bail!("unknown encrypted media mime_code {other}"),
    }
}

/// Decoded 36-byte `TYCUSMED` v1 header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaHeader {
    pub mime_code: u8,
    pub mime: &'static str,
    pub plaintext_len: u64,
    pub salt: [u8; 16],
    pub raw: [u8; MEDIA_HEADER_LEN],
}

impl MediaHeader {
    /// Encode a fresh header with a random 16-byte salt.
    pub fn new(mime: &str, plaintext_len: u64) -> Result<Self> {
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        Self::with_salt(mime_to_code(mime), plaintext_len, salt)
    }

    /// Encode a header with caller-provided salt (useful for deterministic tests).
    pub fn with_salt(mime_code: u8, plaintext_len: u64, salt: [u8; 16]) -> Result<Self> {
        let mime = code_to_mime(mime_code)?;
        ensure!(
            plaintext_len > 0 && plaintext_len <= MAX_MEDIA_PLAINTEXT_LEN,
            "encrypted media plaintext_len {plaintext_len} out of bounds (1..={MAX_MEDIA_PLAINTEXT_LEN})"
        );
        let mut raw = [0u8; MEDIA_HEADER_LEN];
        raw[0..8].copy_from_slice(MEDIA_MAGIC);
        raw[8] = MEDIA_VERSION;
        raw[9] = mime_code;
        raw[10] = 0;
        raw[11] = 0;
        raw[12..20].copy_from_slice(&plaintext_len.to_be_bytes());
        raw[20..36].copy_from_slice(&salt);
        Ok(Self {
            mime_code,
            mime,
            plaintext_len,
            salt,
            raw,
        })
    }

    /// Decode and strictly validate a 36-byte header.
    pub fn decode(raw: [u8; MEDIA_HEADER_LEN]) -> Result<Self> {
        ensure!(&raw[0..8] == MEDIA_MAGIC, "invalid encrypted media magic");
        ensure!(
            raw[8] == MEDIA_VERSION,
            "unsupported encrypted media version {}",
            raw[8]
        );
        let mime_code = raw[9];
        let mime = code_to_mime(mime_code)?;
        ensure!(
            raw[10] == 0 && raw[11] == 0,
            "encrypted media reserved header bytes must be zero"
        );
        let plaintext_len = u64::from_be_bytes(raw[12..20].try_into().expect("8 bytes"));
        ensure!(
            plaintext_len > 0 && plaintext_len <= MAX_MEDIA_PLAINTEXT_LEN,
            "encrypted media plaintext_len {plaintext_len} out of bounds (1..={MAX_MEDIA_PLAINTEXT_LEN})"
        );
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&raw[20..36]);
        Ok(Self {
            mime_code,
            mime,
            plaintext_len,
            salt,
            raw,
        })
    }

    /// Total number of 64 KiB STREAM chunks for `plaintext_len`.
    pub fn chunk_count(&self) -> u64 {
        self.plaintext_len.div_ceil(MEDIA_CHUNK_PLAIN_LEN as u64)
    }

    /// Exact expected on-disk file length including header and all Poly1305 tags.
    pub fn expected_file_len(&self) -> Result<u64> {
        let chunks = self.chunk_count();
        let tags = chunks
            .checked_mul(MEDIA_AEAD_TAG_LEN as u64)
            .ok_or_else(|| anyhow!("tag length overflow"))?;
        (MEDIA_HEADER_LEN as u64)
            .checked_add(self.plaintext_len)
            .and_then(|n| n.checked_add(tags))
            .ok_or_else(|| anyhow!("encrypted media file length overflow"))
    }
}

/// Derive the per-entry 32-byte ChaCha20-Poly1305 key from `K_media`, `salt`,
/// and the 32-byte scoped attachment cache digest (spec/vault.md §4.3).
pub fn derive_media_blob_key(
    k_media: &[u8; 32],
    salt: &[u8; 16],
    cache_digest: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), k_media);
    let mut info = [0u8; INFO_MEDIA_CACHE_PREFIX.len() + 32];
    info[..INFO_MEDIA_CACHE_PREFIX.len()].copy_from_slice(INFO_MEDIA_CACHE_PREFIX);
    info[INFO_MEDIA_CACHE_PREFIX.len()..].copy_from_slice(cache_digest);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, key.as_mut())
        .expect("HKDF-SHA256 expand 32 bytes");
    key
}

fn chunk_nonce(chunk_index: u64, is_final: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&chunk_index.to_be_bytes());
    n[8] = u8::from(is_final);
    n
}

fn create_private_new_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .with_context(|| format!("creating private encrypted media file {}", path.display()))
}

fn reject_symlink(path: &Path, label: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(
                !m.file_type().is_symlink(),
                "refusing symlinked {label} at {}",
                path.display()
            );
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow::Error::new(e).context(format!("inspecting {}", path.display()))),
    }
}

/// Streaming writer that encrypts a known-length plaintext payload into a
/// `TYCUSMED` v1 stream without buffering the entire file in memory.
pub struct MediaEncryptWriter<W: Write> {
    inner: W,
    header: MediaHeader,
    cipher: ChaCha20Poly1305,
    buf: Zeroizing<Vec<u8>>,
    written_plain: u64,
    chunk_index: u64,
    finished: bool,
}

impl<W: Write> MediaEncryptWriter<W> {
    /// Start writing a `TYCUSMED` v1 stream, immediately emitting the 36-byte header.
    pub fn new(
        mut inner: W,
        k_media: &[u8; 32],
        cache_digest: &[u8; 32],
        mime: &str,
        plaintext_len: u64,
    ) -> Result<Self> {
        let header = MediaHeader::new(mime, plaintext_len)?;
        let key = derive_media_blob_key(k_media, &header.salt, cache_digest);
        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        inner
            .write_all(&header.raw)
            .context("writing TYCUSMED header")?;
        Ok(Self {
            inner,
            header,
            cipher,
            buf: Zeroizing::new(Vec::with_capacity(MEDIA_CHUNK_PLAIN_LEN)),
            written_plain: 0,
            chunk_index: 0,
            finished: false,
        })
    }

    fn flush_chunk(&mut self, is_final: bool) -> Result<()> {
        ensure!(!self.buf.is_empty(), "empty chunk in TYCUSMED stream");
        let nonce = chunk_nonce(self.chunk_index, is_final);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &self.buf,
                    aad: &self.header.raw,
                },
            )
            .map_err(|_| anyhow!("encrypting TYCUSMED chunk {}", self.chunk_index))?;
        self.inner
            .write_all(&ct)
            .context("writing encrypted media chunk")?;
        self.buf.clear();
        self.chunk_index += 1;
        Ok(())
    }

    /// Finalize the stream, encrypting the last chunk with `final_flag = 1`.
    pub fn finish(mut self) -> Result<W> {
        ensure!(
            self.written_plain == self.header.plaintext_len,
            "encrypted media length mismatch: wrote {} bytes, expected {}",
            self.written_plain,
            self.header.plaintext_len
        );
        self.flush_chunk(true)?;
        self.inner
            .flush()
            .context("flushing encrypted media stream")?;
        self.finished = true;
        Ok(self.inner)
    }
}

impl<W: Write> Write for MediaEncryptWriter<W> {
    fn write(&mut self, mut src: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(io::Error::other("TYCUSMED writer already finished"));
        }
        let orig_len = src.len();
        let next_total = self
            .written_plain
            .checked_add(orig_len as u64)
            .ok_or_else(|| io::Error::other("plaintext length overflow"))?;
        if next_total > self.header.plaintext_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write exceeds declared TYCUSMED plaintext_len",
            ));
        }

        while !src.is_empty() {
            // Keep at least 1 byte for the final chunk until `finish()` runs:
            // flush a full 64 KiB buffer only when more plaintext bytes remain.
            if self.buf.len() == MEDIA_CHUNK_PLAIN_LEN {
                self.flush_chunk(false)
                    .map_err(|e| io::Error::other(format!("{e:#}")))?;
            }
            let room = MEDIA_CHUNK_PLAIN_LEN - self.buf.len();
            let take = room.min(src.len());
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            self.written_plain += take as u64;
        }
        Ok(orig_len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Encrypt an entire byte slice into a private (`0600`) fsynced `TYCUSMED` file.
pub fn encrypt_bytes_to_file(
    k_media: &[u8; 32],
    cache_digest: &[u8; 32],
    mime: &str,
    plaintext: &[u8],
    dst_path: &Path,
) -> Result<()> {
    encrypt_reader_to_file(
        k_media,
        cache_digest,
        mime,
        plaintext,
        plaintext.len() as u64,
        dst_path,
    )
}

/// Stream-encrypt `plaintext_len` bytes from `reader` into a private (`0600`)
/// create-only, fsynced `TYCUSMED` file at `dst_path`. Callers stage into a
/// temporary sibling path and atomically rename into place; if this function
/// created `dst_path` and fails mid-stream, it removes `dst_path` without
/// touching any pre-existing file (e.g., on `AlreadyExists`).
pub fn encrypt_reader_to_file(
    k_media: &[u8; 32],
    cache_digest: &[u8; 32],
    mime: &str,
    mut reader: impl Read,
    plaintext_len: u64,
    dst_path: &Path,
) -> Result<()> {
    // Validate length up front before touching the filesystem.
    ensure!(
        plaintext_len > 0 && plaintext_len <= MAX_MEDIA_PLAINTEXT_LEN,
        "media plaintext_len {plaintext_len} outside 1..={MAX_MEDIA_PLAINTEXT_LEN}"
    );
    let parent = dst_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    reject_symlink(parent, "encrypted media parent directory")?;
    reject_symlink(dst_path, "encrypted media destination")?;

    // Create the destination file before entering the cleanup scope so an
    // `AlreadyExists` collision can never unlink a file created by another writer.
    let file = create_private_new_file(dst_path)?;

    let res = (|| -> Result<()> {
        let mut writer = MediaEncryptWriter::new(
            io::BufWriter::new(file),
            k_media,
            cache_digest,
            mime,
            plaintext_len,
        )?;
        let mut buf = Zeroizing::new([0u8; 32 * 1024]);
        let mut total = 0u64;
        loop {
            let n = match reader.read(buf.as_mut()) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("reading plaintext media"),
            };
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| anyhow!("plaintext media length overflow"))?;
            ensure!(
                total <= plaintext_len,
                "plaintext media exceeded declared length {plaintext_len}"
            );
            writer.write_all(&buf[..n])?;
        }
        let buf_writer = writer.finish()?;
        let file = buf_writer
            .into_inner()
            .map_err(|e| anyhow!("flushing encrypted media buffer: {}", e.error()))?;
        file.sync_all()
            .with_context(|| format!("fsyncing {}", dst_path.display()))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(dst_path);
    }
    res
}

/// Open an encrypted media file, parse its header, and validate exact on-disk
/// length (`36 + plaintext_len + 16 * ceil(plaintext_len / 65536)`) before any
/// chunk decryption (spec/vault.md §4.3).
pub fn open_and_validate(path: &Path) -> Result<(File, MediaHeader)> {
    reject_symlink(path, "encrypted media")?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("opening encrypted media {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "encrypted media {} is not a regular file",
        path.display()
    );
    let file_len = meta.len();
    ensure!(
        file_len >= MEDIA_HEADER_LEN as u64,
        "encrypted media {} truncated ({} bytes)",
        path.display(),
        file_len
    );
    let mut raw = [0u8; MEDIA_HEADER_LEN];
    file.read_exact(&mut raw)
        .with_context(|| format!("reading header from {}", path.display()))?;
    let header = MediaHeader::decode(raw)?;
    let expected = header.expected_file_len()?;
    ensure!(
        file_len == expected,
        "encrypted media {} length mismatch: got {} bytes, expected {}",
        path.display(),
        file_len,
        expected
    );
    Ok((file, header))
}

/// Decrypt an entire `TYCUSMED` file into memory, returning `(plaintext, mime)`.
pub fn decrypt_file_all(
    path: &Path,
    k_media: &[u8; 32],
    cache_digest: &[u8; 32],
) -> Result<(Vec<u8>, &'static str)> {
    let (file, header) = open_and_validate(path)?;
    let mut out = Vec::with_capacity(header.plaintext_len as usize);
    decrypt_open_range_to_writer(
        file,
        &header,
        k_media,
        cache_digest,
        0,
        header.plaintext_len - 1,
        &mut out,
    )?;
    Ok((out, header.mime))
}

/// Decrypt an inclusive byte range `[start..=end_inclusive]` from an already
/// opened and validated `TYCUSMED` file (eliminating double-open TOCTOU).
pub fn decrypt_open_range_to_writer(
    mut file: File,
    header: &MediaHeader,
    k_media: &[u8; 32],
    cache_digest: &[u8; 32],
    start: u64,
    end_inclusive: u64,
    writer: &mut impl Write,
) -> Result<()> {
    ensure!(
        start <= end_inclusive && end_inclusive < header.plaintext_len,
        "byte range {start}..={end_inclusive} out of bounds for plaintext_len {}",
        header.plaintext_len
    );
    let key = derive_media_blob_key(k_media, &header.salt, cache_digest);
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());

    let total_chunks = header.chunk_count();
    let first_chunk = start / MEDIA_CHUNK_PLAIN_LEN as u64;
    let last_chunk = end_inclusive / MEDIA_CHUNK_PLAIN_LEN as u64;

    let seek_offset = (MEDIA_HEADER_LEN as u64)
        .checked_add(
            first_chunk
                .checked_mul(MEDIA_CHUNK_CIPHER_LEN as u64)
                .ok_or_else(|| anyhow!("chunk seek offset overflow"))?,
        )
        .ok_or_else(|| anyhow!("chunk seek offset overflow"))?;
    file.seek(SeekFrom::Start(seek_offset))
        .context("seeking encrypted media chunk")?;

    let mut ct_buf = Vec::with_capacity(MEDIA_CHUNK_CIPHER_LEN);
    for idx in first_chunk..=last_chunk {
        let is_final = idx + 1 == total_chunks;
        let plain_chunk_len = if is_final {
            let rem = header.plaintext_len % MEDIA_CHUNK_PLAIN_LEN as u64;
            if rem == 0 {
                MEDIA_CHUNK_PLAIN_LEN
            } else {
                rem as usize
            }
        } else {
            MEDIA_CHUNK_PLAIN_LEN
        };
        let cipher_chunk_len = plain_chunk_len + MEDIA_AEAD_TAG_LEN;
        ct_buf.resize(cipher_chunk_len, 0);
        file.read_exact(&mut ct_buf)
            .with_context(|| format!("reading encrypted media chunk {idx}"))?;
        let nonce = chunk_nonce(idx, is_final);
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ct_buf,
                        aad: &header.raw,
                    },
                )
                .map_err(|_| anyhow!("authenticating encrypted media chunk {idx}"))?,
        );
        ensure!(
            pt.len() == plain_chunk_len,
            "decrypted chunk length mismatch"
        );

        let chunk_start_off = idx * MEDIA_CHUNK_PLAIN_LEN as u64;
        let slice_start = start.saturating_sub(chunk_start_off) as usize;
        let slice_end = ((end_inclusive + 1).min(chunk_start_off + plain_chunk_len as u64)
            - chunk_start_off) as usize;
        writer
            .write_all(&pt[slice_start..slice_end])
            .context("writing decrypted media slice")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn roundtrip_single_and_multi_chunk_plus_range_seeks() {
        let dir = tempdir().unwrap();
        let k_media = [0x42u8; 32];
        let digest = [0xABu8; 32];

        // Multi-chunk payload spanning 2 full chunks + 1234-byte tail.
        let payload: Vec<u8> = (0..(MEDIA_CHUNK_PLAIN_LEN * 2 + 1234))
            .map(|i| (i.wrapping_mul(31) ^ (i >> 7)) as u8)
            .collect();
        let path = dir.path().join("v2-test.enc");
        encrypt_bytes_to_file(&k_media, &digest, "video/mp4", &payload, &path).unwrap();

        let (dec, mime) = decrypt_file_all(&path, &k_media, &digest).unwrap();
        assert_eq!(mime, "video/mp4");
        assert_eq!(dec, payload);

        // Cross-chunk range seek (straddling chunk 0 -> chunk 1 -> chunk 2).
        let start = (MEDIA_CHUNK_PLAIN_LEN - 17) as u64;
        let end = (MEDIA_CHUNK_PLAIN_LEN * 2 + 50) as u64;
        let mut range_out = Vec::new();
        let (file, hdr) = open_and_validate(&path).unwrap();
        decrypt_open_range_to_writer(file, &hdr, &k_media, &digest, start, end, &mut range_out)
            .unwrap();
        assert_eq!(hdr.mime, "video/mp4");
        assert_eq!(range_out, &payload[start as usize..=end as usize]);

        // Single-byte tail seek in final chunk.
        let last = (payload.len() - 1) as u64;
        let mut tail_out = Vec::new();
        let (file, hdr) = open_and_validate(&path).unwrap();
        decrypt_open_range_to_writer(file, &hdr, &k_media, &digest, last, last, &mut tail_out)
            .unwrap();
        assert_eq!(tail_out, &payload[last as usize..=last as usize]);
    }

    #[test]
    fn rejects_trailing_bytes_truncation_wrong_digest_and_header_tamper() {
        let dir = tempdir().unwrap();
        let k_media = [0x11u8; 32];
        let digest = [0x22u8; 32];
        let payload = vec![0x77u8; MEDIA_CHUNK_PLAIN_LEN + 100];
        let path = dir.path().join("v2-tamper.enc");
        encrypt_bytes_to_file(&k_media, &digest, "image/jpeg", &payload, &path).unwrap();

        // Wrong scoped digest must fail AEAD auth.
        let wrong_digest = [0x23u8; 32];
        assert!(decrypt_file_all(&path, &k_media, &wrong_digest).is_err());

        // Appending a single trailing byte must be rejected BEFORE decrypting even byte 0.
        let mut bytes = fs::read(&path).unwrap();
        let mut with_trailer = bytes.clone();
        with_trailer.push(0x00);
        let trailer_path = dir.path().join("v2-trailer.enc");
        fs::write(&trailer_path, &with_trailer).unwrap();
        assert!(open_and_validate(&trailer_path).is_err());

        // Truncating 1 byte must be rejected BEFORE decrypting even byte 0.
        let trunc_path = dir.path().join("v2-trunc.enc");
        fs::write(&trunc_path, &bytes[..bytes.len() - 1]).unwrap();
        assert!(open_and_validate(&trunc_path).is_err());

        // Flipping mime_code in header fails AAD verification.
        bytes[9] = 2; // webp instead of jpeg
        let hdr_tamper = dir.path().join("v2-hdr.enc");
        fs::write(&hdr_tamper, &bytes).unwrap();
        assert!(decrypt_file_all(&hdr_tamper, &k_media, &digest).is_err());

        // Non-zero reserved byte fails header decode.
        let mut res_tamper = fs::read(&path).unwrap();
        res_tamper[10] = 1;
        let res_path = dir.path().join("v2-res.enc");
        fs::write(&res_path, &res_tamper).unwrap();
        assert!(open_and_validate(&res_path).is_err());

        // Unknown mime_code fails header decode.
        let mut mime_tamper = fs::read(&path).unwrap();
        mime_tamper[9] = 99;
        let mime_path = dir.path().join("v2-mime.enc");
        fs::write(&mime_path, &mime_tamper).unwrap();
        assert!(open_and_validate(&mime_path).is_err());
    }

    #[test]
    fn exact_chunk_boundary_length_roundtrips() {
        let dir = tempdir().unwrap();
        let k_media = [0x99u8; 32];
        let digest = [0x88u8; 32];
        let payload = vec![0x5Au8; MEDIA_CHUNK_PLAIN_LEN];
        let path = dir.path().join("v2-exact.enc");
        encrypt_bytes_to_file(&k_media, &digest, "audio/ogg", &payload, &path).unwrap();
        let (dec, mime) = decrypt_file_all(&path, &k_media, &digest).unwrap();
        assert_eq!(mime, "audio/ogg");
        assert_eq!(dec, payload);
    }

    #[test]
    fn mime_to_code_strips_parameters_and_write_preserves_existing_on_error() {
        assert_eq!(mime_to_code("audio/ogg; codecs=opus"), 5);
        assert_eq!(mime_to_code("VIDEO/MP4; codecs=\"avc1\""), 6);

        let dir = tempdir().unwrap();
        let k_media = [0x33u8; 32];
        let digest = [0x44u8; 32];
        let path = dir.path().join("v2-atomic.enc");
        encrypt_bytes_to_file(&k_media, &digest, "image/png", b"valid-image", &path).unwrap();

        // Invalid length (0) must fail without deleting or corrupting the existing file.
        assert!(encrypt_bytes_to_file(&k_media, &digest, "image/png", b"", &path).is_err());
        let (dec, mime) = decrypt_file_all(&path, &k_media, &digest).unwrap();
        assert_eq!(mime, "image/png");
        assert_eq!(dec, b"valid-image");

        // AlreadyExists collision must fail without deleting the existing file.
        assert!(
            encrypt_bytes_to_file(&k_media, &digest, "image/png", b"overwrite", &path).is_err()
        );
        let (dec, _) = decrypt_file_all(&path, &k_media, &digest).unwrap();
        assert_eq!(dec, b"valid-image");

        // Short reader failing mid-stream removes its newly created staged file.
        let stage = dir.path().join("v2-short.stage");
        assert!(
            encrypt_reader_to_file(&k_media, &digest, "image/png", &b"short"[..], 100, &stage)
                .is_err()
        );
        assert!(!stage.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_dir = dir.path().join("link_dir");
            symlink(dir.path(), &link_dir).unwrap();
            assert!(
                encrypt_bytes_to_file(
                    &k_media,
                    &digest,
                    "image/png",
                    b"hello",
                    &link_dir.join("out.enc")
                )
                .is_err()
            );
            let link_file = dir.path().join("link.enc");
            symlink(&path, &link_file).unwrap();
            assert!(open_and_validate(&link_file).is_err());
        }
    }
}
