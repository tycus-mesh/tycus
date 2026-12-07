//! Chunked ChaCha20-Poly1305 (RFC 8439) STREAM encryption for media blobs
//! (spec/media.md §2).
//!
//! - Plaintext (`> 0` bytes) is split into consecutive 64 KiB chunks; the
//!   final chunk is 1..=65,536 bytes.
//! - Each encrypted chunk appends a 16-byte Poly1305 tag, so every non-final
//!   encrypted chunk is 65,552 bytes (`CHUNK_CIPHER_LEN`).
//! - Nonce (12 bytes): `chunk_index (u64 BE) || final_flag (0x00 / 0x01) || 0x00 0x00 0x00`.
//! - AAD (17 bytes): `format (0x01) || group_tag (16 bytes)`.
//! - `blob_id` (32 bytes): `SHA-256(ciphertext)`.

use std::io::{Read, Write};

use anyhow::{Result, anyhow, bail, ensure};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use mesh_core::GroupTag;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};

pub use super::{
    AEAD_TAG_LEN, BLOB_FORMAT, BLOB_ID_LEN, CHUNK_CIPHER_LEN, CHUNK_PLAIN_LEN, KEY_LEN,
    MAX_CIPHER_LEN, MIN_CIPHER_LEN,
};

/// Summary returned after encrypting a plaintext stream into a blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedBlob {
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

/// Exact ciphertext size required by spec/media.md §2 for `plaintext_size`,
/// or `None` if `plaintext_size == 0` or the resulting ciphertext exceeds
/// [`MAX_CIPHER_LEN`].
pub fn expected_ciphertext_size(plaintext_size: u32) -> Option<u32> {
    if plaintext_size == 0 {
        return None;
    }
    let plain = u64::from(plaintext_size);
    let chunks = plain.div_ceil(CHUNK_PLAIN_LEN as u64);
    let cipher = plain.checked_add(chunks.checked_mul(AEAD_TAG_LEN as u64)?)?;
    if cipher < u64::from(MIN_CIPHER_LEN) || cipher > u64::from(MAX_CIPHER_LEN) {
        return None;
    }
    u32::try_from(cipher).ok()
}

/// Check the length bounds and invariant of spec/media.md §1–§2.
pub fn validate_sizes(plaintext_size: u32, ciphertext_size: u32) -> Result<()> {
    ensure!(plaintext_size > 0, "blob plaintext must be non-empty");
    ensure!(
        (MIN_CIPHER_LEN..=MAX_CIPHER_LEN).contains(&ciphertext_size),
        "blob ciphertext size {ciphertext_size} outside {MIN_CIPHER_LEN}..={MAX_CIPHER_LEN}"
    );
    let expected = expected_ciphertext_size(plaintext_size).ok_or_else(|| {
        anyhow!("plaintext size {plaintext_size} exceeds maximum ciphertext size")
    })?;
    ensure!(
        ciphertext_size == expected,
        "blob ciphertext size {ciphertext_size} does not match expected {expected} for plaintext {plaintext_size}"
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

/// 17-byte AAD: `format (0x01) || group_tag (16)`.
fn chunk_aad(tag: GroupTag) -> [u8; 17] {
    let mut aad = [0u8; 17];
    aad[0] = BLOB_FORMAT;
    aad[1..17].copy_from_slice(&tag.0);
    aad
}

/// Encrypt one plaintext chunk (`1..=CHUNK_PLAIN_LEN` bytes).
pub fn encrypt_chunk(
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    chunk_index: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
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
    let aad = chunk_aad(tag);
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

/// Decrypt and authenticate one ciphertext chunk (`17..=CHUNK_CIPHER_LEN` bytes).
pub fn decrypt_chunk(
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    chunk_index: u64,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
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
    let aad = chunk_aad(tag);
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

/// Stream-encrypt plaintext from `reader` into `writer`, computing `blob_id = SHA-256(ciphertext)`.
/// Refuses empty plaintext and ciphertext larger than [`MAX_CIPHER_LEN`] (32 MiB).
pub fn encrypt_reader<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &[u8; KEY_LEN],
    tag: GroupTag,
) -> Result<EncryptedBlob> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let aad = chunk_aad(tag);
    let mut hasher = Sha256::new();

    let mut buf = vec![0u8; CHUNK_PLAIN_LEN];
    let mut next_buf = vec![0u8; CHUNK_PLAIN_LEN];

    let mut cur_len = read_chunk(&mut reader, &mut buf)?;
    ensure!(cur_len > 0, "cannot encrypt empty blob");

    let mut chunk_index: u64 = 0;
    let mut plain_total: u64 = 0;
    let mut cipher_total: u64 = 0;

    loop {
        let next_len = if cur_len == CHUNK_PLAIN_LEN {
            read_chunk(&mut reader, &mut next_buf)?
        } else {
            0
        };
        let is_final = next_len == 0;

        plain_total += cur_len as u64;
        let out_chunk_len = cur_len as u64 + AEAD_TAG_LEN as u64;
        cipher_total += out_chunk_len;
        ensure!(
            cipher_total <= u64::from(MAX_CIPHER_LEN),
            "encrypted blob exceeds maximum size of {MAX_CIPHER_LEN} bytes"
        );

        let nonce = chunk_nonce(chunk_index, is_final);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &buf[..cur_len],
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("blob chunk {chunk_index} encryption failed"))?;
        hasher.update(&ct);
        writer.write_all(&ct)?;

        if is_final {
            break;
        }
        chunk_index += 1;
        std::mem::swap(&mut buf, &mut next_buf);
        cur_len = next_len;
    }

    writer.flush()?;
    let digest = hasher.finalize();
    let mut blob_id = [0u8; BLOB_ID_LEN];
    blob_id.copy_from_slice(&digest);

    Ok(EncryptedBlob {
        blob_id,
        plaintext_size: u32::try_from(plain_total).expect("<= MAX_CIPHER_LEN"),
        ciphertext_size: u32::try_from(cipher_total).expect("<= MAX_CIPHER_LEN"),
    })
}

/// Stream-decrypt ciphertext from `reader` into `writer`, verifying size
/// invariants, every chunk's Poly1305 tag (including `final_flag` on the last
/// chunk), absence of trailing bytes, and `SHA-256(ciphertext) == expected_blob_id`.
pub fn decrypt_reader<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    expected_blob_id: &[u8; BLOB_ID_LEN],
    plaintext_size: u32,
    ciphertext_size: u32,
) -> Result<()> {
    validate_sizes(plaintext_size, ciphertext_size)?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let aad = chunk_aad(tag);
    let mut hasher = Sha256::new();

    let mut remaining = ciphertext_size as usize;
    let mut buf = vec![0u8; CHUNK_CIPHER_LEN];
    let mut chunk_index: u64 = 0;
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
        writer.write_all(&pt)?;
        plain_written += pt.len() as u64;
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
        plain_written == u64::from(plaintext_size),
        "decrypted plaintext size {plain_written} does not match expected {plaintext_size}"
    );
    writer.flush()?;
    Ok(())
}

/// Convenience in-memory encryption.
pub fn encrypt_bytes(
    plaintext: &[u8],
    key: &[u8; KEY_LEN],
    tag: GroupTag,
) -> Result<(Vec<u8>, EncryptedBlob)> {
    let mut out = Vec::new();
    let meta = encrypt_reader(plaintext, &mut out, key, tag)?;
    Ok((out, meta))
}

/// Convenience in-memory decryption.
pub fn decrypt_bytes(
    ciphertext: &[u8],
    key: &[u8; KEY_LEN],
    tag: GroupTag,
    expected_blob_id: &[u8; BLOB_ID_LEN],
    plaintext_size: u32,
    ciphertext_size: u32,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(plaintext_size as usize);
    decrypt_reader(
        ciphertext,
        &mut out,
        key,
        tag,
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
    fn size_invariant_edges() {
        assert_eq!(expected_ciphertext_size(0), None);
        assert_eq!(expected_ciphertext_size(1), Some(17));
        assert_eq!(expected_ciphertext_size(65_536), Some(65_552));
        assert_eq!(expected_ciphertext_size(65_537), Some(65_552 + 17));
        // Largest plaintext whose ciphertext fits 32 MiB:
        // 511 full chunks = 511 * 65_552 = 33_497_072; remaining = 57_360 -> 57_344 plain + 16 tag.
        let max_plain = 511 * 65_536 + (MAX_CIPHER_LEN - 511 * 65_552 - 16);
        assert_eq!(expected_ciphertext_size(max_plain), Some(MAX_CIPHER_LEN));
        assert_eq!(expected_ciphertext_size(max_plain + 1), None);
        assert!(validate_sizes(1, 17).is_ok());
        assert!(validate_sizes(1, 18).is_err());
        assert!(validate_sizes(0, 17).is_err());
    }

    #[test]
    fn roundtrip_single_exact_and_multi_chunk() {
        let key = generate_key();
        let g = tag(0x42);
        for len in [
            1usize,
            17,
            65_535,
            65_536,
            65_537,
            2 * 65_536,
            2 * 65_536 + 123,
        ] {
            let plain: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                .collect();
            let (ct, meta) = encrypt_bytes(&plain, &key, g).unwrap();
            assert_eq!(meta.plaintext_size as usize, len);
            assert_eq!(meta.ciphertext_size as usize, ct.len());
            assert_eq!(
                expected_ciphertext_size(meta.plaintext_size),
                Some(meta.ciphertext_size)
            );
            let dec = decrypt_bytes(
                &ct,
                &key,
                g,
                &meta.blob_id,
                meta.plaintext_size,
                meta.ciphertext_size,
            )
            .unwrap();
            assert_eq!(dec, plain, "roundtrip failed for len={len}");
        }
    }

    #[test]
    fn empty_and_oversize_refused() {
        let key = generate_key();
        let g = tag(1);
        assert!(encrypt_bytes(&[], &key, g).is_err());

        // Plaintext that would exceed MAX_CIPHER_LEN is rejected during streaming.
        let too_big = vec![0u8; MAX_CIPHER_LEN as usize];
        assert!(encrypt_bytes(&too_big, &key, g).is_err());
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
        let plain: Vec<u8> = (0..(2 * CHUNK_PLAIN_LEN + 42))
            .map(|i| (i % 251) as u8)
            .collect();
        let (ct, _meta) = encrypt_bytes(&plain, &key, g).unwrap();

        let p0 = decrypt_chunk(&key, g, 0, false, &ct[..CHUNK_CIPHER_LEN]).unwrap();
        let p1 = decrypt_chunk(
            &key,
            g,
            1,
            false,
            &ct[CHUNK_CIPHER_LEN..2 * CHUNK_CIPHER_LEN],
        )
        .unwrap();
        let p2 = decrypt_chunk(&key, g, 2, true, &ct[2 * CHUNK_CIPHER_LEN..]).unwrap();
        assert_eq!([p0, p1, p2].concat(), plain);

        // Using wrong final flag fails.
        assert!(decrypt_chunk(&key, g, 0, true, &ct[..CHUNK_CIPHER_LEN]).is_err());
        assert!(decrypt_chunk(&key, g, 2, false, &ct[2 * CHUNK_CIPHER_LEN..]).is_err());
    }
}
