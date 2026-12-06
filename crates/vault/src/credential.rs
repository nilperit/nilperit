//! The keys that a vault has: the credential (format.md 3.2.4).

use crate::cipher::SealedCipher;
use nilperit_crypto::{Keys, ReadPublicKey, RootSeed, WriterKey};

/// The credential of a vault: the public part of the read key and the writer key.
///
/// It lets a vault add data and read back the W objects. It cannot open an R object, because
/// it has no private part of the read key (ADR 0004). It is never written to a store.
pub struct Credential {
    writer: WriterKey,
    read_public_key: ReadPublicKey,
}

impl Credential {
    /// Collects the keys of a vault.
    pub fn new(writer: WriterKey, read_public_key: ReadPublicKey) -> Self {
        Self {
            writer,
            read_public_key,
        }
    }

    /// Derives the credential from the root seed (format.md 3.2.9). The root seed is not
    /// kept, and neither is the private part of the read key.
    pub fn from_seed(seed: &RootSeed) -> Self {
        Self::new(seed.writer_key(), seed.read_key().public_key())
    }

    /// The keys that a reader needs to open the vault as a vault does: without the read key
    /// (format.md 3.2.4).
    pub fn reader_keys(&self) -> Keys {
        Keys::for_node(
            WriterKey::from_bytes(*self.writer.as_bytes()),
            self.read_public_key.clone(),
        )
    }

    /// A cipher that seals the packs of a new pack builder with these keys.
    pub fn cipher(&self) -> SealedCipher {
        SealedCipher::new(
            WriterKey::from_bytes(*self.writer.as_bytes()),
            self.read_public_key.clone(),
        )
    }

    /// The writer key.
    pub fn writer(&self) -> &WriterKey {
        &self.writer
    }

    /// The public part of the read key. It is what a vault seals pack keys to.
    pub fn read_public_key(&self) -> &ReadPublicKey {
        &self.read_public_key
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credential(..)")
    }
}
