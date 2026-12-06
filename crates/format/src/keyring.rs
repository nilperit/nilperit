//! The keys of a store, as the reader sees them (format.md 3.3).
//!
//! The reader does not link the crypto crate. It asks a [`Keyring`] to open the parts of a
//! sealed store that are encrypted, and to make object IDs. The crypto crate implements the
//! trait. A pack with the cipher suite `none` has nothing to open: the reader needs the
//! keyring then only for the object IDs, which are keyed hashes until step 2 of the roadmap.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

/// Why a keyring could not open something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyringError {
    /// The tag is not correct: the bytes are damaged, or they belong to another store, or to
    /// another place in the store (the associated data does not fit).
    NotAuthentic,
    /// The object is an R object, and the keyring has no read key. A vault never has it
    /// (ADR 0004).
    NoReadKey,
    /// The seal of the pack key does not open with the read key.
    Seal,
}

impl fmt::Display for KeyringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAuthentic => f.write_str("the tag is not correct"),
            Self::NoReadKey => f.write_str("the read key is not here"),
            Self::Seal => f.write_str("the seal does not open"),
        }
    }
}

impl core::error::Error for KeyringError {}

/// A content hash that takes the plaintext in parts (format.md 5.3.1).
pub trait ContentHasher {
    /// Adds plaintext.
    fn update(&mut self, data: &[u8]);
    /// The hash of all plaintext so far.
    fn finalize(&self) -> [u8; 32];
}

/// What a reader needs from the keys of a store.
///
/// Every method gets the bytes that a file or a pack holds, and returns the plaintext. The
/// associated data and the keys are the rules of format.md 3.3 and 6.7.
pub trait Keyring {
    /// The object ID of stored bytes with this type (format.md 4.7).
    fn object_id(&self, object_type: u32, stored: &[u8]) -> [u8; 32];

    /// The item key of an item (format.md 5.6.5), or `None` when a part is too large to hash.
    fn item_key(&self, source_id: &[u8], native_id: &[u8]) -> Option<[u8; 32]>;

    /// Starts a content hash (format.md 5.3.1).
    fn content_hasher(&self) -> Box<dyn ContentHasher>;

    /// Opens the packed object table of a sealed pack (format.md 6.7.3.4). `header_hash` is
    /// the BLAKE3 hash of the header of the pack.
    fn open_table(&self, header_hash: &[u8; 32], packed: &[u8]) -> Result<Vec<u8>, KeyringError>;

    /// Opens a packed W object of a sealed pack (format.md 6.7.2.3). `aad` is the associated
    /// data: the object ID and the type ID.
    fn open_w_object(&self, aad: &[u8], packed: &[u8]) -> Result<Vec<u8>, KeyringError>;

    /// Opens a packed R object of a sealed pack. It opens the seal of the pack key first
    /// (format.md 3.3.2.3), then the object.
    fn open_r_object(
        &self,
        seal: &[u8],
        header_hash: &[u8; 32],
        aad: &[u8],
        packed: &[u8],
    ) -> Result<Vec<u8>, KeyringError>;

    /// Opens the file of a snapshot header in a sealed store (format.md 3.3.7.1).
    fn open_snapshot_header(&self, file: &[u8]) -> Result<Vec<u8>, KeyringError>;

    /// Whether `mac` is the MAC of a config map (format.md 3.3.8).
    fn verify_config(&self, map: &[u8], mac: &[u8; 32]) -> bool;

    /// Whether `key` is the public part of the read key of this keyring (format.md 3.3.9).
    fn is_read_public_key(&self, key: &[u8]) -> bool;
}
