//! Encrypted media blobs (spec/media.md): chunked ChaCha20-Poly1305 STREAM
//! crypto (§2), filesystem-backed mailbox blob storage with TTL and fair-share
//! eviction (§5), and the `msg-blob/1` QUIC protocol (§4).

pub mod crypto;
pub mod proto;
pub mod store;

/// Blob encryption format version (spec/media.md §2).
pub const BLOB_FORMAT: u8 = 0x01;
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
/// ChaCha20-Poly1305 key size (bytes).
pub const KEY_LEN: usize = 32;
/// SHA-256 blob identifier size (bytes).
pub const BLOB_ID_LEN: usize = 32;

pub use crypto::{
    EncryptedBlob, decrypt_bytes, decrypt_chunk, decrypt_reader, encrypt_bytes, encrypt_chunk,
    encrypt_reader, expected_ciphertext_size, generate_key, validate_sizes,
};
pub use proto::{
    BlobAuth, BlobAuthResult, BlobClientError, BlobErrorCode, BlobServer, HEADER_LEN,
    MAX_ACTIVE_CONNECTIONS, MAX_CONNECTIONS_PER_PEER, OP_GET, OP_PUT, PROTO_VERSION, get_bytes,
    get_file, put_bytes, put_file,
};
pub use store::{BlobStore, MAX_BLOBS, MIN_CHARGED_BYTES, charged_bytes};
