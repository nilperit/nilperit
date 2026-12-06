//! Making a new vault (format.md 7.2, 7.4.2).

use crate::credential::Credential;
use nilperit_crypto::{RootSeed, config_mac};
use nilperit_format::pack::{CipherSuite, FORMAT_VERSION, HASH_BLAKE3};
use nilperit_format::{StoreEssentials, StoreId};
use nilperit_journal::{InitError, WriteTarget, create_store};
use rand_core::CryptoRng;

/// Makes a new vault on a target and returns its store ID.
///
/// It refuses a target that has a config file, a pack or a snapshot header. It writes
/// `config-a` and then `config-b` (format.md 7.2.5). The config has sequence 1, the cipher
/// suite of a vault, the public part of the read key of `seed`, a MAC, and the default
/// chunking profiles.
pub async fn create_vault<T: WriteTarget, R: CryptoRng>(
    target: &T,
    seed: &RootSeed,
    rng: &mut R,
) -> Result<StoreId, InitError> {
    let credential = Credential::from_seed(seed);
    let essentials = |store_id| StoreEssentials {
        format_version: FORMAT_VERSION,
        store_id,
        cipher_suite: CipherSuite::Sealed,
        hash: HASH_BLAKE3.into(),
        read_public_key: Some(credential.read_public_key().to_bytes().to_vec()),
    };
    let mac = |map: &[u8]| config_mac(&credential.writer().config_mac_key(), map);
    create_store(target, essentials, mac, rng).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{TestRng, block_on};
    use nilperit_crypto::Keys;
    use nilperit_journal::create_journal;
    use nilperit_reader::layout::{CONFIG_A, CONFIG_B};
    use nilperit_reader::{MemoryTarget, Store, StoreError, Target};

    fn seed() -> RootSeed {
        RootSeed::from_bytes([7; 32])
    }

    #[test]
    fn makes_a_vault_that_the_reader_opens_with_the_keys_of_the_seed() {
        let target = MemoryTarget::new();
        let id = block_on(create_vault(&target, &seed(), &mut TestRng::new(1))).unwrap();
        let vault = block_on(Store::open(&target, Keys::from_seed(&seed()))).unwrap();
        let config = vault.config();
        assert_eq!(config.essentials.store_id, id);
        assert_eq!(config.sequence, 1);
        assert_eq!(config.essentials.cipher_suite, CipherSuite::Sealed);
        assert_eq!(
            config.essentials.read_public_key,
            Some(seed().read_key().public_key().to_bytes().to_vec())
        );
        // Both copies are the same file, and a vault with no key does not open it.
        assert_eq!(
            block_on(target.read(CONFIG_A)).unwrap(),
            block_on(target.read(CONFIG_B)).unwrap()
        );
        assert!(matches!(
            block_on(Store::open_journal(&target)),
            Err(StoreError::NoValidConfig)
        ));
    }

    #[test]
    fn another_seed_does_not_open_the_vault() {
        let target = MemoryTarget::new();
        block_on(create_vault(&target, &seed(), &mut TestRng::new(1))).unwrap();
        let other = RootSeed::from_bytes([8; 32]);
        assert!(matches!(
            block_on(Store::open(&target, Keys::from_seed(&other))),
            Err(StoreError::NoValidConfig)
        ));
    }

    #[test]
    fn a_vault_never_goes_over_a_journal_or_another_vault() {
        let journal = MemoryTarget::new();
        block_on(create_journal(&journal, &mut TestRng::new(1))).unwrap();
        let result = block_on(create_vault(&journal, &seed(), &mut TestRng::new(2)));
        assert!(matches!(result, Err(InitError::NotEmpty)));
        let vault = MemoryTarget::new();
        block_on(create_vault(&vault, &seed(), &mut TestRng::new(1))).unwrap();
        let result = block_on(create_vault(&vault, &seed(), &mut TestRng::new(2)));
        assert!(matches!(result, Err(InitError::NotEmpty)));
    }
}
