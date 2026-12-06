//! The file of a snapshot header in a sealed store (format.md 3.3.7.1).

use crate::credential::Credential;
use nilperit_crypto::encrypt;
use nilperit_format::{ObjectError, SnapshotHeader};
use rand_core::CryptoRng;
use std::fmt;

/// A snapshot header could not be sealed.
#[derive(Debug)]
pub enum HeaderError {
    /// The snapshot header is not valid.
    Header(ObjectError),
    /// The encryption failed.
    Encryption,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(e) => write!(f, "the snapshot header is not valid: {e}"),
            Self::Encryption => f.write_str("the encryption failed"),
        }
    }
}

impl std::error::Error for HeaderError {}

/// The file of a snapshot header in a vault: one W object, with a random nonce, the
/// ciphertext and the tag. The associated data is empty. `nilperit_journal::commit` writes it
/// after the packs.
pub fn sealed_header_file<R: CryptoRng>(
    credential: &Credential,
    header: &SnapshotHeader,
    rng: &mut R,
) -> Result<Vec<u8>, HeaderError> {
    let stored = header.encode().map_err(HeaderError::Header)?;
    encrypt(
        &credential.writer().snapshot_header_key(),
        &[],
        &stored,
        rng,
    )
    .map_err(|_| HeaderError::Encryption)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create::create_vault;
    use crate::test_util::{TestRng, block_on};
    use nilperit_crypto::{Keys, RootSeed};
    use nilperit_format::object_type::{CHUNK, DELTA_ENTRY};
    use nilperit_format::{DeltaEntry, PackClass, SnapshotId, SourceId};
    use nilperit_journal::{PackBuilder, WriterLock, commit};
    use nilperit_reader::{MemoryTarget, Vault};

    #[test]
    fn a_sealed_commit_is_a_vault_that_the_reader_reads() {
        let seed = RootSeed::from_bytes([7; 32]);
        let credential = Credential::from_seed(&seed);
        let target = MemoryTarget::new();
        let mut rng = TestRng::new(1);
        block_on(create_vault(&target, &seed, &mut rng)).unwrap();
        let essentials = block_on(Vault::open(&target, Keys::from_seed(&seed)))
            .unwrap()
            .config()
            .essentials
            .clone();

        // One pack with a chunk and an entry, sealed, and the sealed snapshot header.
        let source = SourceId::from_bytes([1; 16]);
        let snapshot_id = SnapshotId::from_bytes([2; 16]);
        let mut builder = PackBuilder::with_cipher(credential.cipher(), PackClass::Data);
        builder.add(CHUNK, b"a chunk", false, &mut rng).unwrap();
        let entry = DeltaEntry {
            source_id: source,
            sequence: 1,
            parent: None,
            snapshot_id,
            time: 1_700_000_000_000,
            connector_cursor: None,
            changed: Vec::new(),
            deleted: Vec::new(),
        };
        let entry_id = builder
            .add(DELTA_ENTRY, &entry.encode().unwrap(), false, &mut rng)
            .unwrap();
        let pack = builder.finish(&mut rng).unwrap();
        let header = SnapshotHeader {
            source_id: source,
            snapshot_id,
            time: entry.time,
            item_map_root: None,
            parent_snapshot: None,
            journal_entry: entry_id,
            journal_sequence: 1,
            statistics: None,
            vault: essentials,
        };
        let file = sealed_header_file(&credential, &header, &mut rng).unwrap();
        // The file is encrypted: the source ID does not show.
        assert!(!file.windows(16).any(|w| w == [1u8; 16]));

        let lock = block_on(WriterLock::acquire(&target, 1, 600_000, &mut rng)).unwrap();
        block_on(commit(&lock, &[pack], &snapshot_id, &file, || 2)).unwrap();

        // An owner reads the header and the pack. A vault with no read key reads the header
        // too: it is a W object.
        for keys in [Keys::from_seed(&seed), credential.reader_keys()] {
            let vault = block_on(Vault::open(&target, keys)).unwrap();
            let snapshots = block_on(vault.read_snapshots()).unwrap();
            assert!(snapshots.skipped().is_empty());
            assert_eq!(snapshots.headers(), std::slice::from_ref(&header));
            let index = block_on(vault.scan_packs()).unwrap();
            assert_eq!(index.packs().count(), 1);
            assert!(index.contains(&entry_id));
        }
    }
}
