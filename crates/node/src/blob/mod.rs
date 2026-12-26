//! Encrypted media blobs (spec/media.md): chunked ChaCha20-Poly1305 STREAM
//! crypto (§2), filesystem-backed mailbox blob storage with TTL and fair-share
//! eviction (§5), and the `msg-blob/1` QUIC protocol (§4).

pub mod crypto;
pub mod proto;
pub mod store;

/// Legacy unpadded blob encryption format version (spec/media.md §2).
pub const BLOB_FORMAT_V1: u8 = 0x01;
/// Bucket-padded blob encryption format version (spec/media.md §2).
pub const BLOB_FORMAT_V2: u8 = 0x02;
/// Default blob encryption format emitted for new uploads (spec/media.md §2).
pub const BLOB_FORMAT: u8 = BLOB_FORMAT_V2;
/// Plaintext chunk size: 64 KiB (spec/media.md §2).
pub const CHUNK_PLAIN_LEN: usize = 65_536;
/// Poly1305 authentication tag length (bytes).
pub const AEAD_TAG_LEN: usize = 16;
/// Encrypted size of every non-final chunk (spec/media.md §2).
pub const CHUNK_CIPHER_LEN: usize = CHUNK_PLAIN_LEN + AEAD_TAG_LEN;
/// Minimum ciphertext size: 1 byte plaintext + 16-byte tag (spec/media.md §1).
pub const MIN_CIPHER_LEN: u32 = 17;
/// Maximum ciphertext size: 32 MiB (spec/media.md §1).
pub const MAX_CIPHER_LEN: u32 = 33_554_432;
/// Minimum padded plaintext bucket size for format `0x02`: 16 KiB (spec/media.md §2).
pub const MIN_PADDED_PLAIN_LEN: u32 = 16_384;
/// Maximum plaintext size whose chunked-AEAD ciphertext fits [`MAX_CIPHER_LEN`]
/// (511 full 64 KiB chunks + 57,344 B final chunk = 33,546,240 B; spec/media.md §2).
pub const MAX_PLAIN_LEN: u32 = 33_546_240;
/// ChaCha20-Poly1305 key size (bytes).
pub const KEY_LEN: usize = 32;
/// SHA-256 blob identifier size (bytes).
pub const BLOB_ID_LEN: usize = 32;

pub use crypto::{
    EncryptedBlob, decrypt_bytes, decrypt_chunk, decrypt_reader, encrypt_bytes,
    encrypt_bytes_with_format, encrypt_chunk, encrypt_reader, encrypt_reader_with_format,
    expected_ciphertext_size, expected_ciphertext_size_for_format, generate_key,
    padded_plaintext_size, validate_sizes,
};
pub use proto::{
    BlobAuth, BlobAuthResult, BlobClientError, BlobErrorCode, BlobServer, HEADER_LEN,
    MAX_ACTIVE_CONNECTIONS, MAX_CONNECTIONS_PER_PEER, OP_GET, OP_PUT, PROTO_VERSION, get_bytes,
    get_file, put_bytes, put_file,
};
pub use store::{BlobStore, MAX_BLOBS, MIN_CHARGED_BYTES, charged_bytes};
