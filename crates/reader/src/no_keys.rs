//! The keyring of a store that has no keys.

use alloc::vec::Vec;
use nilperit_format::{Keyring, KeyringError};

/// A keyring with no key. A reader of a journal uses it (format.md 7.4.1): a journal has nothing
/// to open, and every hash in the format uses no key. A sealed pack, or a config with a MAC,
/// is refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKeys;

impl Keyring for NoKeys {
    fn open_table(&self, _: &[u8; 32], _: &[u8]) -> Result<Vec<u8>, KeyringError> {
        Err(KeyringError::NotAuthentic)
    }

    fn open_w_object(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, KeyringError> {
        Err(KeyringError::NotAuthentic)
    }

    fn open_r_object(
        &self,
        _: &[u8],
        _: &[u8; 32],
        _: &[u8],
        _: &[u8],
    ) -> Result<Vec<u8>, KeyringError> {
        Err(KeyringError::NoReadKey)
    }

    fn open_snapshot_header(&self, _: &[u8]) -> Result<Vec<u8>, KeyringError> {
        Err(KeyringError::NotAuthentic)
    }

    fn verify_config(&self, _: &[u8], _: &[u8; 32]) -> bool {
        false
    }

    fn is_read_public_key(&self, _: &[u8]) -> bool {
        false
    }
}
