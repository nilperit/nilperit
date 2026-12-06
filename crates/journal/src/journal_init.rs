//! Making a new journal (format.md 7.2, 7.4.1).

use crate::chunking::default_profiles;
use crate::target::WriteTarget;
use nilperit_format::pack::{CipherSuite, FORMAT_VERSION, HASH_BLAKE3};
use nilperit_format::{
    ObjectError, StoreConfig, StoreEssentials, StoreId, join_config_file, plain_check_value,
};
use nilperit_reader::TargetError;
use nilperit_reader::layout::{CONFIG_A, CONFIG_B, PACKS_DIR, SNAPSHOTS_DIR};
use rand_core::CryptoRng;
use std::fmt;

/// A vault could not be made.
#[derive(Debug)]
pub enum InitError {
    /// The target already has a store config, packs or snapshot headers. NilPerit
    /// never writes a new vault over data (ADR 0010).
    NotEmpty,
    /// The target failed.
    Target(TargetError),
    /// The store config is not valid.
    Config(ObjectError),
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEmpty => f.write_str("the target already holds a vault or its data"),
            Self::Target(e) => e.fmt(f),
            Self::Config(e) => write!(f, "the store config is not valid: {e}"),
        }
    }
}

impl std::error::Error for InitError {}

impl From<TargetError> for InitError {
    fn from(e: TargetError) -> Self {
        Self::Target(e)
    }
}

/// Checks that a target has no store config, no pack and no snapshot header, so that
/// `create_vault` can make a vault on it. A program can call this before it asks the
/// person to do something that cannot be undone, such as writing down a recovery phrase.
pub async fn check_empty<T: WriteTarget>(target: &T) -> Result<(), InitError> {
    for path in [CONFIG_A, CONFIG_B] {
        match target.len(path).await {
            Ok(_) => return Err(InitError::NotEmpty),
            Err(TargetError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    for dir in [PACKS_DIR, SNAPSHOTS_DIR] {
        if !target.list(dir).await?.is_empty() {
            return Err(InitError::NotEmpty);
        }
    }
    Ok(())
}

/// Makes a new journal on a target and returns its store ID. A journal has the cipher suite
/// `none`: its config has no key, and ends with a check value (format.md 3.3.8, 7.4.1).
///
/// It refuses a target that has a config file, a pack or a snapshot header. It writes
/// `config-a` and then `config-b` (format.md 7.2.5). The config has sequence 1, the default
/// chunking profiles, and a check value at the end.
pub async fn create_journal<T: WriteTarget, R: CryptoRng>(
    target: &T,
    rng: &mut R,
) -> Result<StoreId, InitError> {
    let essentials = |store_id| StoreEssentials {
        format_version: FORMAT_VERSION,
        store_id,
        cipher_suite: CipherSuite::None,
        hash: HASH_BLAKE3.into(),
        read_public_key: None,
    };
    create_store(target, essentials, plain_check_value, rng).await
}

/// Makes a new store on a target and returns its store ID: the part that a journal and a
/// vault have in common. `essentials` makes the essential fields for the new store ID, and
/// `value_at_the_end` makes the 32 bytes at the end of the config file from its map (a check
/// value, or a MAC).
pub async fn create_store<T: WriteTarget, R: CryptoRng>(
    target: &T,
    essentials: impl FnOnce(StoreId) -> StoreEssentials,
    value_at_the_end: impl FnOnce(&[u8]) -> [u8; 32],
    rng: &mut R,
) -> Result<StoreId, InitError> {
    check_empty(target).await?;

    let mut id = [0u8; 16];
    rng.fill_bytes(&mut id);
    let store_id = StoreId::from_bytes(id);
    let config = StoreConfig {
        essentials: essentials(store_id),
        sequence: 1,
        chunking_profiles: default_profiles(),
    };
    let map = config.encode().map_err(InitError::Config)?;
    let file = join_config_file(&map, &value_at_the_end(&map)).map_err(InitError::Config)?;
    target.put(CONFIG_A, &file).await?;
    target.put(CONFIG_B, &file).await?;
    Ok(store_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{Flaky, TestRng, block_on};
    use nilperit_format::PackName;
    use nilperit_reader::layout::pack_path;
    use nilperit_reader::{MemoryTarget, Store, StoreError, Target};

    #[test]
    fn makes_a_journal_that_the_reader_opens_with_no_key() {
        let target = MemoryTarget::new();
        let id = block_on(create_journal(&target, &mut TestRng::new(1))).unwrap();
        let vault = block_on(Store::open_journal(&target)).unwrap();
        let config = vault.config();
        assert_eq!(config.essentials.store_id, id);
        assert_eq!(config.sequence, 1);
        assert_eq!(config.essentials.format_version, FORMAT_VERSION);
        assert_eq!(config.essentials.cipher_suite, CipherSuite::None);
        assert_eq!(config.essentials.read_public_key, None);
        assert_eq!(config.chunking_profiles, default_profiles());
        // The file ends with the BLAKE3 hash of the map. Both copies are the same file.
        let file = block_on(target.read(CONFIG_A)).unwrap();
        let (map, value) = nilperit_format::split_config_file(&file).unwrap();
        assert_eq!(value, plain_check_value(map));
        assert_eq!(file, block_on(target.read(CONFIG_B)).unwrap());
    }

    #[test]
    fn each_journal_has_its_own_id() {
        let a = block_on(create_journal(&MemoryTarget::new(), &mut TestRng::new(1))).unwrap();
        let b = block_on(create_journal(&MemoryTarget::new(), &mut TestRng::new(2))).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn never_writes_over_a_store_or_its_data() {
        // A config file, or only the second copy.
        for path in [CONFIG_A, CONFIG_B] {
            let target = MemoryTarget::new();
            target.insert(path, vec![1, 2, 3]);
            let result = block_on(create_journal(&target, &mut TestRng::new(1)));
            assert!(matches!(result, Err(InitError::NotEmpty)), "{path}");
            assert_eq!(block_on(target.read(path)).unwrap(), [1, 2, 3]);
        }
        // A pack, or a snapshot header.
        let pack = pack_path(&PackName::from_bytes([0xab; 32]));
        for path in [pack.as_str(), "snapshots/00112233445566778899aabbccddeeff"] {
            let target = MemoryTarget::new();
            target.insert(path, vec![1]);
            let result = block_on(create_journal(&target, &mut TestRng::new(1)));
            assert!(matches!(result, Err(InitError::NotEmpty)), "{path}");
            assert!(block_on(target.len(CONFIG_A)).is_err());
        }
    }

    #[test]
    fn writes_config_a_before_config_b() {
        let target = MemoryTarget::new();
        let flaky = Flaky::new(&target, 2);
        block_on(create_journal(&flaky, &mut TestRng::new(1))).unwrap();
        assert_eq!(*flaky.log.borrow(), [CONFIG_A, CONFIG_B]);
    }

    #[test]
    fn a_crash_between_the_copies_leaves_a_journal_that_opens() {
        // Format.md 7.2.5: after a crash, one copy can be missing.
        let target = MemoryTarget::new();
        let flaky = Flaky::new(&target, 1);
        let result = block_on(create_journal(&flaky, &mut TestRng::new(1)));
        assert!(matches!(result, Err(InitError::Target(_))));
        assert!(block_on(target.len(CONFIG_B)).is_err());
        assert!(block_on(Store::open_journal(&target)).is_ok());
    }

    #[test]
    fn a_failure_at_the_first_write_leaves_nothing() {
        let target = MemoryTarget::new();
        let flaky = Flaky::new(&target, 0);
        assert!(block_on(create_journal(&flaky, &mut TestRng::new(1))).is_err());
        assert!(block_on(target.len(CONFIG_A)).is_err());
    }

    #[test]
    fn a_journal_does_not_open_when_its_config_is_damaged() {
        let target = MemoryTarget::new();
        block_on(create_journal(&target, &mut TestRng::new(1))).unwrap();
        for path in [CONFIG_A, CONFIG_B] {
            let mut file = block_on(target.read(path)).unwrap();
            file[3] ^= 1;
            target.insert(path, file);
        }
        assert!(matches!(
            block_on(Store::open_journal(&target)),
            Err(StoreError::NoValidConfig)
        ));
    }
}
