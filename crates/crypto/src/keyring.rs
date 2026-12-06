//! The keys that a reader uses, and the [`Keyring`] of the format crate on top of them.

use alloc::vec::Vec;

use nilperit_format::{Keyring, KeyringError};

use crate::{
    AeadKey, ReadKey, ReadPublicKey, RootSeed, WriterKey, decrypt, open_seal, verify_config_mac,
};

/// The keys that a reader of a sealed store uses.
///
/// A reader needs the writer key for the W objects and the read key for the R objects. A
/// vault does not have the read key (ADR 0004): it can read the W objects and nothing else.
pub struct Keys {
    writer: WriterKey,
    read: Option<ReadKey>,
    read_public_key: ReadPublicKey,
}

impl Keys {
    /// Collects the keys of an owner: all keys.
    pub fn new(writer: WriterKey, read: ReadKey) -> Self {
        Self {
            writer,
            read_public_key: read.public_key(),
            read: Some(read),
        }
    }

    /// Collects the keys of a vault (format.md 3.2.4): without the read key. The public part of
    /// the read key is for the check of the store config.
    pub fn for_node(writer: WriterKey, read_public_key: ReadPublicKey) -> Self {
        Self {
            writer,
            read: None,
            read_public_key,
        }
    }

    /// Derives all keys from the root seed (format.md 3.2.9).
    pub fn from_seed(seed: &RootSeed) -> Self {
        Self::new(seed.writer_key(), seed.read_key())
    }

    /// The writer key.
    pub fn writer(&self) -> &WriterKey {
        &self.writer
    }

    /// The read key. A vault does not have it.
    pub fn read(&self) -> Option<&ReadKey> {
        self.read.as_ref()
    }

    /// The public part of the read key.
    pub fn read_public_key(&self) -> &ReadPublicKey {
        &self.read_public_key
    }
}

impl core::fmt::Debug for Keys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Keys(..)")
    }
}

impl Keyring for Keys {
    fn open_table(&self, header_hash: &[u8; 32], packed: &[u8]) -> Result<Vec<u8>, KeyringError> {
        decrypt(&self.writer.pack_table_key(), header_hash, packed)
            .map_err(|_| KeyringError::NotAuthentic)
    }

    fn open_w_object(&self, aad: &[u8], packed: &[u8]) -> Result<Vec<u8>, KeyringError> {
        decrypt(&self.writer.pack_object_key(), aad, packed).map_err(|_| KeyringError::NotAuthentic)
    }

    fn open_r_object(
        &self,
        seal: &[u8],
        header_hash: &[u8; 32],
        aad: &[u8],
        packed: &[u8],
    ) -> Result<Vec<u8>, KeyringError> {
        let read = self.read.as_ref().ok_or(KeyringError::NoReadKey)?;
        let pack_key: AeadKey =
            open_seal(read, seal, header_hash).map_err(|_| KeyringError::Seal)?;
        decrypt(&pack_key, aad, packed).map_err(|_| KeyringError::NotAuthentic)
    }

    fn open_snapshot_header(&self, file: &[u8]) -> Result<Vec<u8>, KeyringError> {
        decrypt(&self.writer.snapshot_header_key(), &[], file)
            .map_err(|_| KeyringError::NotAuthentic)
    }

    fn verify_config(&self, map: &[u8], mac: &[u8; 32]) -> bool {
        verify_config_mac(&self.writer.config_mac_key(), map, mac)
    }

    fn is_read_public_key(&self, key: &[u8]) -> bool {
        self.read_public_key.to_bytes()[..] == *key
    }
}
