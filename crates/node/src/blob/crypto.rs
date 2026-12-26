//! Chunked ChaCha20-Poly1305 (RFC 8439) STREAM encryption for media blobs
//! (spec/media.md §2).
//!
//! - Format `0x01` (legacy unpadded): encrypts `plaintext` directly with AAD
//!   `0x01 || group_tag (16 bytes)`.
//! - Format `0x02` (bucket-padded, default for new uploads): appends zero
//!   (`0x00`) padding bytes up to [`padded_plaintext_size`] (power-of-two
//!   buckets starting at 16 KiB, clamped at [`MAX_PLAIN_LEN`]) and encrypts
//!   with AAD `0x02 || group_tag (16 bytes)`. Receivers strip and strictly
//!   verify every trailing padding byte is `0x00`.
//! - Plaintext stream (`> 0` bytes) is split into consecutive 64 KiB chunks;
//!   the final chunk is 1..=65,536 bytes.
//! - Each encrypted chunk appends a 16-byte Poly1305 tag, so every non-final
//!   encrypted chunk is 65,552 bytes (`CHUNK_CIPHER_LEN`).
//! - Nonce (12 bytes): `chunk_index (u64 BE) || final_flag (0x00 / 0x01) || 0x00 0x00 0x00`.
//! - `blob_id` (32 bytes): `SHA-256(ciphertext)`.

use std::io::{Read, Write};

use anyhow::{Result, anyhow, bail, ensure};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use mesh_core::GroupTag;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};

pub use super::{
    AEAD_TAG_LEN, BLOB_FORMAT, BLOB_FORMAT_V1, BLOB_FORMAT_V2, BLOB_ID_LEN, CHUNK_CIPHER_LEN,
    CHUNK_PLAIN_LEN, KEY_LEN, MAX_CIPHER_LEN, MAX_PLAIN_LEN, MIN_CIPHER_LEN, MIN_PADDED_PLAIN_LEN,
};

/// Summary returned after encrypting a plaintext stream into a blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub format: u8,
    pub blob_id: [u8; BLOB_ID_LEN],
    pub plaintext_size: u32,
    pub ciphertext_size: u32,
}

/// Generate a fresh uniformly random 32-byte ChaCha20-Poly1305 key.
pub fn generate_key() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    rand::rng().fill_bytes(&mut key);
    key
}

/// Deterministic power-of-two padded plaintext size for format `0x02`
/// (spec/media.md §2): minimum 16 KiB (`16,384` B), doubling by powers of two
/// (`16 KiB, 32 KiB, 64 KiB, ...`), clamped at [`MAX_PLAIN_LEN`] (`33,546,240` B).
/// Returns `None` if `plaintext_size == 0` or `plaintext_size > MAX_PLAIN_LEN`.
pub const fn padded_plaintext_size(plaintext_size: u32) -> Option<u32> {
    if plaintext_size == 0 || plaintext_size > MAX_PLAIN_LEN {
        return None;
    }
    if plaintext_size <= MIN_PADDED_PLAIN_LEN {
        return Some(MIN_PADDED_PLAIN_LEN);
    }
    let bucket = plaintext_size.next_power_of_two();
    if bucket > MAX_PLAIN_LEN {
        Some(MAX_PLAIN_LEN)
    } else {
        Some(bucket)
    }
}

/// Exact ciphertext size for a raw STREAM plaintext stream of `stream_len`
/// bytes (format `0x01`, or format `0x02` given its padded plaintext length),
/// or `None` if `stream_len == 0` or the resulting ciphertext exceeds
/// [`MAX_CIPHER_LEN`].
pub fn expected_ciphertext_size(stream_len: u32) -> Option<u32> {
    if stream_len == 0 {
        return None;
    }
    let plain = u64::from(stream_len);
    let chunks = plain.div_ceil(CHUNK_PLAIN_LEN as u64);
    let cipher = plain.checked_add(chunks.checked_mul(AEAD_TAG_LEN as u64)?)?;
    if cipher < u64::from(MIN_CIPHER_LEN) || cipher > u64::from(MAX_CIPHER_LEN) {
        return None;
    }
    u32::try_from(cipher).ok()
}

/// Exact ciphertext size required by spec/media.md §2 for `(format, plaintext_size)`,
/// or `None` if `format` is unsupported, `plaintext_size == 0`, or the
/// resulting ciphertext exceeds [`MAX_CIPHER_LEN`].
pub fn expected_ciphertext_size_for_format(format: u8, plaintext_size: u32) -> Option<u32> {
    match format {
        BLOB_FORMAT_V1 => expected_ciphertext_size(plaintext_size),
        BLOB_FORMAT_V2 => expected_ciphertext_size(padded_plaintext_size(plaintext_size)?),
        _ => None,
    }
}

fn check_format(format: u8) -> Result<()> {
    ensure!(
        matches!(format, BLOB_FORMAT_V1 | BLOB_FORMAT_V2),
        "unsupported blob format 0x{format:02x}"
    );
    Ok(())
}

/// Check the format, length bounds, and length invariant of spec/media.md §1–§2.
pub fn validate_sizes(format: u8, plaintext_size: u32, ciphertext_size: u32) -> Result<()> {
    check_format(format)?;
    ensure!(plaintext_size > 0, "blob plaintext must be non-empty");
    ensure!(
        (MIN_CIPHER_LEN..=MAX_CIPHER_LEN).contains(&ciphertext_size),
        "blob ciphertext size {ciphertext_size} outside {MIN_CIPHER_LEN}..={MAX_CIPHER_LEN}"
    );
    let expected =
        expected_ciphertext_size_for_format(format, plaintext_size).ok_or_else(|| {
            anyhow!("plaintext size {plaintext_size} exceeds maximum ciphertext size")
        })?;
    ensure!(
        ciphertext_size == expected,
        "blob ciphertext size {ciphertext_size} does not match expected {expected} for format 0x{format:02x} plaintext {plaintext_size}"
    );
    Ok(())
}

/// 12-byte chunk nonce: `chunk_index (8 BE) || final_flag (1) || 0x00 0x00 0x00`.
fn chunk_nonce(chunk_index: u64, is_final: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&chunk_index.to_be_bytes());
    n[8] = u8::from(is_final);
    n
}

/// 17-byte AAD: `format (1) || group_tag (16)`.
fn chunk_aad(format: u8, tag: GroupTag) -> [u8; 17] {
    let mut aad = [0u8; 17];
    aad[0] = format;
    aad[1..17].copy_from_slice(&tag.0);
    aad
}

/// Encrypt one plaintext chunk (`1..=CHUNK_PLAIN_LEN` bytes) under `format`.
pub fn encrypt_chunk(
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    format: u8,
    chunk_index: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    check_format(format)?;
    ensure!(
        !plaintext.is_empty() && plaintext.len() <= CHUNK_PLAIN_LEN,
        "plaintext chunk length {} outside 1..={CHUNK_PLAIN_LEN}",
        plaintext.len()
    );
    if !is_final {
        ensure!(
            plaintext.len() == CHUNK_PLAIN_LEN,
            "non-final plaintext chunk must be {CHUNK_PLAIN_LEN} bytes, got {}",
            plaintext.len()
        );
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = chunk_nonce(chunk_index, is_final);
    let aad = chunk_aad(format, tag);
    cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("blob chunk encryption failed"))
}

/// Decrypt and authenticate one ciphertext chunk (`17..=CHUNK_CIPHER_LEN` bytes) under `format`.
pub fn decrypt_chunk(
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    format: u8,
    chunk_index: u64,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    check_format(format)?;
    ensure!(
        ciphertext.len() >= MIN_CIPHER_LEN as usize && ciphertext.len() <= CHUNK_CIPHER_LEN,
        "ciphertext chunk length {} outside {MIN_CIPHER_LEN}..={CHUNK_CIPHER_LEN}",
        ciphertext.len()
    );
    if !is_final {
        ensure!(
            ciphertext.len() == CHUNK_CIPHER_LEN,
            "non-final ciphertext chunk must be {CHUNK_CIPHER_LEN} bytes, got {}",
            ciphertext.len()
        );
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = chunk_nonce(chunk_index, is_final);
    let aad = chunk_aad(format, tag);
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("blob chunk {chunk_index} authentication failed"))
}

/// Read up to `buf.len()` bytes, retrying on `Interrupted`, stopping only at
/// EOF or when `buf` is full.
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

/// Stream-encrypt plaintext from `reader` into `writer` using format `0x02`
/// (bucket-padded, spec/media.md §2), computing `blob_id = SHA-256(ciphertext)`.
/// Refuses empty plaintext and plaintext larger than [`MAX_PLAIN_LEN`].
pub fn encrypt_reader<R: Read, W: Write>(
    reader: R,
    writer: W,
    key: &[u8; KEY_LEN],
    tag: GroupTag,
) -> Result<EncryptedBlob> {
    encrypt_reader_with_format(reader, writer, key, tag, BLOB_FORMAT_V2)
}

/// Stream-encrypt plaintext from `reader` into `writer` using an explicit blob
/// format (`0x01` legacy unpadded or `0x02` bucket-padded), computing
/// `blob_id = SHA-256(ciphertext)`.
pub fn encrypt_reader_with_format<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    format: u8,
) -> Result<EncryptedBlob> {
    check_format(format)?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let aad = chunk_aad(format, tag);
    let mut hasher = Sha256::new();

    let mut buf = vec![0u8; CHUNK_PLAIN_LEN];
    let mut next_buf = vec![0u8; CHUNK_PLAIN_LEN];

    let mut cur_len = read_chunk(&mut reader, &mut buf)?;
    ensure!(cur_len > 0, "cannot encrypt empty blob");

    let mut chunk_index: u64 = 0;
    let mut plain_total: u64 = 0;
    let mut cipher_total: u64 = 0;

    let mut emit_chunk = |idx: u64, is_final: bool, plain_chunk: &[u8]| -> Result<()> {
        cipher_total += plain_chunk.len() as u64 + AEAD_TAG_LEN as u64;
        ensure!(
            cipher_total <= u64::from(MAX_CIPHER_LEN),
            "encrypted blob exceeds maximum size of {MAX_CIPHER_LEN} bytes"
        );
        let nonce = chunk_nonce(idx, is_final);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plain_chunk,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("blob chunk {idx} encryption failed"))?;
        hasher.update(&ct);
        writer.write_all(&ct)?;
        Ok(())
    };

    loop {
        let next_len = if cur_len == CHUNK_PLAIN_LEN {
            read_chunk(&mut reader, &mut next_buf)?
        } else {
            0
        };
        plain_total += cur_len as u64;
        ensure!(
            plain_total <= u64::from(MAX_PLAIN_LEN),
            "encrypted blob exceeds maximum size of {MAX_CIPHER_LEN} bytes"
        );

        if next_len > 0 {
            emit_chunk(chunk_index, false, &buf[..cur_len])?;
            chunk_index += 1;
            std::mem::swap(&mut buf, &mut next_buf);
            cur_len = next_len;
            continue;
        }

        // Plaintext EOF reached: append trailing zero padding for format `0x02`.
        let mut pad_remaining: u64 = match format {
            BLOB_FORMAT_V1 => 0,
            BLOB_FORMAT_V2 => {
                let padded = padded_plaintext_size(plain_total as u32)
                    .ok_or_else(|| anyhow!("plaintext size {plain_total} exceeds maximum"))?;
                u64::from(padded) - plain_total
            }
            _ => unreachable!("validated by check_format"),
        };

        if pad_remaining > 0 && cur_len < CHUNK_PLAIN_LEN {
            let fill = (CHUNK_PLAIN_LEN - cur_len).min(pad_remaining as usize);
            buf[cur_len..cur_len + fill].fill(0);
            cur_len += fill;
            pad_remaining -= fill as u64;
        }
        emit_chunk(chunk_index, pad_remaining == 0, &buf[..cur_len])?;

        if pad_remaining > 0 {
            buf.fill(0);
            while pad_remaining > 0 {
                chunk_index += 1;
                let take = (pad_remaining as usize).min(CHUNK_PLAIN_LEN);
                pad_remaining -= take as u64;
                emit_chunk(chunk_index, pad_remaining == 0, &buf[..take])?;
            }
        }
        break;
    }

    writer.flush()?;
    let digest = hasher.finalize();
    let mut blob_id = [0u8; BLOB_ID_LEN];
    blob_id.copy_from_slice(&digest);

    Ok(EncryptedBlob {
        format,
        blob_id,
        plaintext_size: u32::try_from(plain_total).expect("<= MAX_PLAIN_LEN"),
        ciphertext_size: u32::try_from(cipher_total).expect("<= MAX_CIPHER_LEN"),
    })
}

/// Stream-decrypt ciphertext from `reader` into `writer`, verifying format and
/// size invariants, every chunk's Poly1305 tag (including `final_flag` on the
/// last chunk), all-zero trailing padding for format `0x02`, absence of
/// trailing bytes, and `SHA-256(ciphertext) == expected_blob_id`.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_reader<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    format: u8,
    expected_blob_id: &[u8; BLOB_ID_LEN],
    plaintext_size: u32,
    ciphertext_size: u32,
) -> Result<()> {
    validate_sizes(format, plaintext_size, ciphertext_size)?;
    let expected_total_plain = match format {
        BLOB_FORMAT_V1 => u64::from(plaintext_size),
        BLOB_FORMAT_V2 => u64::from(
            padded_plaintext_size(plaintext_size)
                .ok_or_else(|| anyhow!("plaintext size {plaintext_size} exceeds maximum"))?,
        ),
        _ => unreachable!("validated by validate_sizes"),
    };
    let cipher = ChaCha20Poly1305::new(key.into());
    let aad = chunk_aad(format, tag);
    let mut hasher = Sha256::new();

    let mut remaining = ciphertext_size as usize;
    let mut buf = vec![0u8; CHUNK_CIPHER_LEN];
    let mut chunk_index: u64 = 0;
    let mut plain_seen: u64 = 0;
    let mut plain_written: u64 = 0;

    while remaining > 0 {
        let want = remaining.min(CHUNK_CIPHER_LEN);
        let is_final = remaining <= CHUNK_CIPHER_LEN;
        let got = read_chunk(&mut reader, &mut buf[..want])?;
        if got != want {
            bail!(
                "truncated blob ciphertext at chunk {chunk_index}: expected {want} bytes, got {got}"
            );
        }
        hasher.update(&buf[..want]);
        let nonce = chunk_nonce(chunk_index, is_final);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &buf[..want],
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("blob chunk {chunk_index} authentication failed"))?;

        let plain_left = u64::from(plaintext_size).saturating_sub(plain_seen);
        let data_len = (pt.len() as u64).min(plain_left) as usize;
        let pad = &pt[data_len..];
        ensure!(
            pad.iter().fold(0u8, |acc, &b| acc | b) == 0,
            "blob chunk {chunk_index} contains non-zero padding byte"
        );
        if data_len > 0 {
            writer.write_all(&pt[..data_len])?;
            plain_written += data_len as u64;
        }
        plain_seen += pt.len() as u64;
        remaining -= want;
        chunk_index += 1;
    }

    // Refuse trailing bytes beyond `ciphertext_size`.
    let mut extra = [0u8; 1];
    if read_chunk(&mut reader, &mut extra)? != 0 {
        bail!("blob ciphertext has trailing bytes past declared size {ciphertext_size}");
    }

    let digest = hasher.finalize();
    ensure!(
        digest.as_slice() == expected_blob_id,
        "blob SHA-256 mismatch"
    );
    ensure!(
        plain_seen == expected_total_plain,
        "decrypted stream size {plain_seen} does not match expected {expected_total_plain}"
    );
    ensure!(
        plain_written == u64::from(plaintext_size),
        "decrypted plaintext size {plain_written} does not match expected {plaintext_size}"
    );
    writer.flush()?;
    Ok(())
}

/// Convenience in-memory encryption (format `0x02`, bucket-padded).
pub fn encrypt_bytes(
    plaintext: &[u8],
    key: &[u8; KEY_LEN],
    tag: GroupTag,
) -> Result<(Vec<u8>, EncryptedBlob)> {
    encrypt_bytes_with_format(plaintext, key, tag, BLOB_FORMAT_V2)
}

/// Convenience in-memory encryption with an explicit blob format (`0x01` or `0x02`).
pub fn encrypt_bytes_with_format(
    plaintext: &[u8],
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    format: u8,
) -> Result<(Vec<u8>, EncryptedBlob)> {
    let mut out = Vec::new();
    let meta = encrypt_reader_with_format(plaintext, &mut out, key, tag, format)?;
    Ok((out, meta))
}

/// Convenience in-memory decryption.
pub fn decrypt_bytes(
    ciphertext: &[u8],
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    format: u8,
    expected_blob_id: &[u8; BLOB_ID_LEN],
    plaintext_size: u32,
    ciphertext_size: u32,
) -> Result<Vec<u8>> {
    validate_sizes(format, plaintext_size, ciphertext_size)?;
    let mut out = Vec::with_capacity(plaintext_size as usize);
    decrypt_reader(
        ciphertext,
        &mut out,
        key,
        tag,
        format,
        expected_blob_id,
        plaintext_size,
        ciphertext_size,
    )?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(b: u8) -> GroupTag {
        GroupTag([b; 16])
    }

    #[test]
    fn size_invariant_and_bucket_edges() {
        assert_eq!(expected_ciphertext_size(0), None);
        assert_eq!(expected_ciphertext_size(1), Some(17));
        assert_eq!(expected_ciphertext_size(65_536), Some(65_552));
        assert_eq!(expected_ciphertext_size(65_537), Some(65_552 + 17));
        // Largest plaintext whose ciphertext fits 32 MiB:
        // 511 full chunks = 511 * 65_552 = 33_497_072; remaining = 57_360 -> 57_344 plain + 16 tag.
        let max_plain = 511 * 65_536 + (MAX_CIPHER_LEN - 511 * 65_552 - 16);
        assert_eq!(max_plain, MAX_PLAIN_LEN);
        assert_eq!(expected_ciphertext_size(max_plain), Some(MAX_CIPHER_LEN));
        assert_eq!(expected_ciphertext_size(max_plain + 1), None);

        // Format 0x02 bucket boundaries.
        assert_eq!(padded_plaintext_size(0), None);
        assert_eq!(padded_plaintext_size(1), Some(16_384));
        assert_eq!(padded_plaintext_size(16_384), Some(16_384));
        assert_eq!(padded_plaintext_size(16_385), Some(32_768));
        assert_eq!(padded_plaintext_size(32_768), Some(32_768));
        assert_eq!(padded_plaintext_size(32_769), Some(65_536));
        assert_eq!(padded_plaintext_size(65_536), Some(65_536));
        assert_eq!(padded_plaintext_size(65_537), Some(131_072));
        assert_eq!(
            padded_plaintext_size(16 * 1024 * 1024),
            Some(16 * 1024 * 1024)
        );
        assert_eq!(
            padded_plaintext_size(16 * 1024 * 1024 + 1),
            Some(MAX_PLAIN_LEN)
        );
        assert_eq!(padded_plaintext_size(MAX_PLAIN_LEN), Some(MAX_PLAIN_LEN));
        assert_eq!(padded_plaintext_size(MAX_PLAIN_LEN + 1), None);
        assert_eq!(padded_plaintext_size(u32::MAX), None);

        // Format-specific expected ciphertext sizes & validation.
        assert_eq!(
            expected_ciphertext_size_for_format(BLOB_FORMAT_V1, 1),
            Some(17)
        );
        assert_eq!(
            expected_ciphertext_size_for_format(BLOB_FORMAT_V2, 1),
            Some(16_384 + 16)
        );
        assert_eq!(
            expected_ciphertext_size_for_format(BLOB_FORMAT_V2, 16_384),
            Some(16_384 + 16)
        );
        assert_eq!(
            expected_ciphertext_size_for_format(BLOB_FORMAT_V2, 16_385),
            Some(32_768 + 16)
        );
        assert_eq!(
            expected_ciphertext_size_for_format(BLOB_FORMAT_V2, 65_536),
            Some(65_552)
        );
        assert_eq!(
            expected_ciphertext_size_for_format(BLOB_FORMAT_V2, 65_537),
            Some(2 * 65_552)
        );
        assert_eq!(
            expected_ciphertext_size_for_format(BLOB_FORMAT_V2, MAX_PLAIN_LEN),
            Some(MAX_CIPHER_LEN)
        );
        assert_eq!(expected_ciphertext_size_for_format(0x03, 1), None);

        assert!(validate_sizes(BLOB_FORMAT_V1, 1, 17).is_ok());
        assert!(validate_sizes(BLOB_FORMAT_V1, 1, 18).is_err());
        assert!(validate_sizes(BLOB_FORMAT_V1, 0, 17).is_err());
        assert!(validate_sizes(BLOB_FORMAT_V2, 1, 16_400).is_ok());
        assert!(validate_sizes(BLOB_FORMAT_V2, 1, 17).is_err());
        assert!(validate_sizes(BLOB_FORMAT_V2, 1, 16_401).is_err());
        assert!(validate_sizes(0x03, 1, 17).is_err());
    }

    #[test]
    fn roundtrip_v2_and_legacy_v1_single_exact_and_multi_chunk() {
        let key = generate_key();
        let g = tag(0x42);
        for len in [
            1usize,
            17,
            16_384,
            16_385,
            65_535,
            65_536,
            65_537,
            2 * 65_536,
            2 * 65_536 + 123,
            3 * 65_536, // exact chunk multiple but not power-of-two -> adds an all-padding chunk
        ] {
            let plain: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                .collect();

            // Default format 0x02 (bucket-padded).
            let (ct, meta) = encrypt_bytes(&plain, &key, g).unwrap();
            assert_eq!(meta.format, BLOB_FORMAT_V2);
            assert_eq!(meta.plaintext_size as usize, len);
            assert_eq!(meta.ciphertext_size as usize, ct.len());
            assert_eq!(
                expected_ciphertext_size_for_format(BLOB_FORMAT_V2, meta.plaintext_size),
                Some(meta.ciphertext_size)
            );
            let dec = decrypt_bytes(
                &ct,
                &key,
                g,
                BLOB_FORMAT_V2,
                &meta.blob_id,
                meta.plaintext_size,
                meta.ciphertext_size,
            )
            .unwrap();
            assert_eq!(dec, plain, "v2 roundtrip failed for len={len}");

            // Legacy format 0x01 (unpadded) remains fully decryptable.
            let (ct_v1, meta_v1) =
                encrypt_bytes_with_format(&plain, &key, g, BLOB_FORMAT_V1).unwrap();
            assert_eq!(meta_v1.format, BLOB_FORMAT_V1);
            assert_eq!(meta_v1.plaintext_size as usize, len);
            assert_eq!(meta_v1.ciphertext_size as usize, ct_v1.len());
            assert_eq!(
                expected_ciphertext_size_for_format(BLOB_FORMAT_V1, meta_v1.plaintext_size),
                Some(meta_v1.ciphertext_size)
            );
            let dec_v1 = decrypt_bytes(
                &ct_v1,
                &key,
                g,
                BLOB_FORMAT_V1,
                &meta_v1.blob_id,
                meta_v1.plaintext_size,
                meta_v1.ciphertext_size,
            )
            .unwrap();
            assert_eq!(dec_v1, plain, "v1 roundtrip failed for len={len}");
        }
    }

    #[test]
    fn empty_and_oversize_refused_and_max_plain_accepted() {
        let key = generate_key();
        let g = tag(1);
        assert!(encrypt_bytes(&[], &key, g).is_err());
        assert!(encrypt_bytes_with_format(&[], &key, g, BLOB_FORMAT_V1).is_err());

        // Exact MAX_PLAIN_LEN succeeds and produces exactly MAX_CIPHER_LEN bytes.
        let meta = encrypt_reader(
            std::io::repeat(0x5A).take(u64::from(MAX_PLAIN_LEN)),
            std::io::sink(),
            &key,
            g,
        )
        .unwrap();
        assert_eq!(meta.format, BLOB_FORMAT_V2);
        assert_eq!(meta.plaintext_size, MAX_PLAIN_LEN);
        assert_eq!(meta.ciphertext_size, MAX_CIPHER_LEN);

        // Plaintext 1 byte over MAX_PLAIN_LEN is rejected during streaming.
        assert!(
            encrypt_reader(
                std::io::repeat(0x5A).take(u64::from(MAX_PLAIN_LEN) + 1),
                std::io::sink(),
                &key,
                g,
            )
            .is_err()
        );
    }

    #[test]
    fn v2_aad_separation_and_nonzero_padding_rejected() {
        let key = generate_key();
        let g = tag(0x77);

        // At 16 KiB, v1 and v2 have the exact same ciphertext_size (16,400 B),
        // yet their distinct AAD (0x01 || tag vs 0x02 || tag) prevents confusion.
        let exact_16k = vec![0x33u8; 16_384];
        let (ct_v1, meta_v1) =
            encrypt_bytes_with_format(&exact_16k, &key, g, BLOB_FORMAT_V1).unwrap();
        let (ct_v2, meta_v2) = encrypt_bytes(&exact_16k, &key, g).unwrap();
        assert_eq!(meta_v1.ciphertext_size, meta_v2.ciphertext_size);
        assert_ne!(ct_v1, ct_v2);
        assert!(
            decrypt_bytes(
                &ct_v1,
                &key,
                g,
                BLOB_FORMAT_V2,
                &meta_v1.blob_id,
                meta_v1.plaintext_size,
                meta_v1.ciphertext_size,
            )
            .is_err(),
            "v1 ciphertext must not decrypt as v2"
        );
        assert!(
            decrypt_bytes(
                &ct_v2,
                &key,
                g,
                BLOB_FORMAT_V1,
                &meta_v2.blob_id,
                meta_v2.plaintext_size,
                meta_v2.ciphertext_size,
            )
            .is_err(),
            "v2 ciphertext must not decrypt as v1"
        );

        // Non-zero padding byte in the tail of the last data chunk is rejected.
        let mut padded_single = vec![0u8; 16_384];
        padded_single[..100].fill(0xAB);
        padded_single[100] = 0x01; // first padding byte is non-zero
        let bad_ct1 = encrypt_chunk(&key, g, BLOB_FORMAT_V2, 0, true, &padded_single).unwrap();
        let bad_id1: [u8; 32] = Sha256::digest(&bad_ct1).into();
        let err = decrypt_bytes(
            &bad_ct1,
            &key,
            g,
            BLOB_FORMAT_V2,
            &bad_id1,
            100,
            bad_ct1.len() as u32,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("non-zero padding"),
            "unexpected error: {err:#}"
        );

        // Non-zero padding byte in a subsequent all-padding chunk is also rejected.
        // plaintext_size = 131,073 -> padded_size = 262,144 (4 chunks of 64 KiB; chunk 3 is all padding).
        let mut ct_multi = Vec::new();
        let data_chunk = vec![0xCDu8; CHUNK_PLAIN_LEN];
        ct_multi.extend_from_slice(
            &encrypt_chunk(&key, g, BLOB_FORMAT_V2, 0, false, &data_chunk).unwrap(),
        );
        ct_multi.extend_from_slice(
            &encrypt_chunk(&key, g, BLOB_FORMAT_V2, 1, false, &data_chunk).unwrap(),
        );
        let mut chunk2 = vec![0u8; CHUNK_PLAIN_LEN];
        chunk2[0] = 0xEF; // byte 131,072 (the last plaintext byte)
        ct_multi
            .extend_from_slice(&encrypt_chunk(&key, g, BLOB_FORMAT_V2, 2, false, &chunk2).unwrap());
        let mut chunk3 = vec![0u8; CHUNK_PLAIN_LEN];
        chunk3[CHUNK_PLAIN_LEN - 1] = 0x80; // final padding byte is non-zero
        ct_multi
            .extend_from_slice(&encrypt_chunk(&key, g, BLOB_FORMAT_V2, 3, true, &chunk3).unwrap());
        let bad_id_multi: [u8; 32] = Sha256::digest(&ct_multi).into();
        let err = decrypt_bytes(
            &ct_multi,
            &key,
            g,
            BLOB_FORMAT_V2,
            &bad_id_multi,
            131_073,
            ct_multi.len() as u32,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("non-zero padding"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn tamper_cross_group_truncation_and_trailing_rejected() {
        let key = generate_key();
        let g1 = tag(1);
        let g2 = tag(2);
        let plain = vec![0xab; CHUNK_PLAIN_LEN + 500];
        let (ct, meta) = encrypt_bytes(&plain, &key, g1).unwrap();

        // Wrong group tag (AAD binds group_tag).
        assert!(
            decrypt_bytes(
                &ct,
                &key,
                g2,
                meta.format,
                &meta.blob_id,
                meta.plaintext_size,
                meta.ciphertext_size
            )
            .is_err()
        );

        // Wrong key.
        let other_key = generate_key();
        assert!(
            decrypt_bytes(
                &ct,
                &other_key,
                g1,
                meta.format,
                &meta.blob_id,
                meta.plaintext_size,
                meta.ciphertext_size
            )
            .is_err()
        );

        // Wrong blob_id.
        let mut bad_id = meta.blob_id;
        bad_id[0] ^= 1;
        assert!(
            decrypt_bytes(
                &ct,
                &key,
                g1,
                meta.format,
                &bad_id,
                meta.plaintext_size,
                meta.ciphertext_size
            )
            .is_err()
        );

        // Bit flip in ciphertext.
        let mut flipped = ct.clone();
        flipped[10] ^= 0x80;
        let flipped_id: [u8; 32] = Sha256::digest(&flipped).into();
        assert!(
            decrypt_bytes(
                &flipped,
                &key,
                g1,
                meta.format,
                &flipped_id,
                meta.plaintext_size,
                meta.ciphertext_size
            )
            .is_err()
        );

        // Truncation at chunk boundary: final_flag = 0x00 on chunk 0, so claiming it is a 1-chunk
        // blob must fail authentication even with a recomputed blob_id.
        let trunc = &ct[..CHUNK_CIPHER_LEN];
        let trunc_id: [u8; 32] = Sha256::digest(trunc).into();
        assert!(
            decrypt_bytes(
                trunc,
                &key,
                g1,
                meta.format,
                &trunc_id,
                CHUNK_PLAIN_LEN as u32,
                CHUNK_CIPHER_LEN as u32
            )
            .is_err()
        );

        // Trailing bytes rejected.
        let mut trailing = ct.clone();
        trailing.push(0);
        assert!(
            decrypt_bytes(
                &trailing,
                &key,
                g1,
                meta.format,
                &meta.blob_id,
                meta.plaintext_size,
                meta.ciphertext_size
            )
            .is_err()
        );
    }

    #[test]
    fn chunk_level_decrypt_matches_streaming_for_resume() {
        let key = generate_key();
        let g = tag(9);
        // 2 * 64 KiB + 42 -> padded to 256 KiB (4 full 64 KiB chunks).
        let plain: Vec<u8> = (0..(2 * CHUNK_PLAIN_LEN + 42))
            .map(|i| (i % 251) as u8)
            .collect();
        let (ct, meta) = encrypt_bytes(&plain, &key, g).unwrap();
        assert_eq!(meta.ciphertext_size as usize, 4 * CHUNK_CIPHER_LEN);

        let p0 = decrypt_chunk(&key, g, BLOB_FORMAT_V2, 0, false, &ct[..CHUNK_CIPHER_LEN]).unwrap();
        let p1 = decrypt_chunk(
            &key,
            g,
            BLOB_FORMAT_V2,
            1,
            false,
            &ct[CHUNK_CIPHER_LEN..2 * CHUNK_CIPHER_LEN],
        )
        .unwrap();
        let p2 = decrypt_chunk(
            &key,
            g,
            BLOB_FORMAT_V2,
            2,
            false,
            &ct[2 * CHUNK_CIPHER_LEN..3 * CHUNK_CIPHER_LEN],
        )
        .unwrap();
        let p3 = decrypt_chunk(
            &key,
            g,
            BLOB_FORMAT_V2,
            3,
            true,
            &ct[3 * CHUNK_CIPHER_LEN..],
        )
        .unwrap();
        let full = [p0, p1, p2, p3].concat();
        assert_eq!(&full[..plain.len()], plain.as_slice());
        assert!(full[plain.len()..].iter().all(|&b| b == 0));

        // Using wrong final flag or wrong format fails.
        assert!(decrypt_chunk(&key, g, BLOB_FORMAT_V2, 0, true, &ct[..CHUNK_CIPHER_LEN]).is_err());
        assert!(
            decrypt_chunk(
                &key,
                g,
                BLOB_FORMAT_V2,
                3,
                false,
                &ct[3 * CHUNK_CIPHER_LEN..]
            )
            .is_err()
        );
        assert!(decrypt_chunk(&key, g, BLOB_FORMAT_V1, 0, false, &ct[..CHUNK_CIPHER_LEN]).is_err());
    }
}
