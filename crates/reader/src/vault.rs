//! Opening a vault: choosing the vault config (format.md 7.2.6).

use crate::layout::{CONFIG_A, CONFIG_B};
use crate::pack::{ObjectReadError, Pack, PackOpenError};
use crate::target::{Target, TargetError};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use nilperit_format::{
    CipherSuite, Keyring, ObjectError, ObjectId, PackName, VaultConfig, plain_check_value,
    split_config_file,
};

/// A vault could not be opened.
#[derive(Debug)]
pub enum VaultError {
    /// The target failed.
    Target(TargetError),
    /// No config file is valid: both are missing, damaged, or not authentic.
    /// Salvage (format.md 10.7) can rebuild the essential fields.
    NoValidConfig,
    /// The config is not the config of this vault: two valid files with the same
    /// sequence differ, or the read public key is not the one that the recovery
    /// phrase gives (format.md 3.3.9.1, 7.2.6).
    ChangedConfig,
    /// The format version of the vault is higher than this code knows. The person
    /// must use a newer version or the reader in the vault (format.md 9.5).
    NewerFormat(u32),
    /// The vault uses an algorithm that this code does not know.
    UnknownAlgorithm,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Target(e) => e.fmt(f),
            Self::NoValidConfig => f.write_str("no valid vault config"),
            Self::ChangedConfig => f.write_str("the vault config was changed"),
            Self::NewerFormat(v) => write!(f, "the vault uses format version {v}, which is newer"),
            Self::UnknownAlgorithm => f.write_str("the vault uses an unknown algorithm"),
        }
    }
}

impl core::error::Error for VaultError {}

impl From<TargetError> for VaultError {
    fn from(e: TargetError) -> Self {
        Self::Target(e)
    }
}

/// An open vault: a target, its vault config, and the keys to read it.
pub struct Vault<T> {
    target: T,
    config: VaultConfig,
    keys: Box<dyn Keyring>,
}

impl<T: Target> Vault<T> {
    /// Opens a store with the given keys. A vault uses keys without the read key: it opens the
    /// store and reads every W object, and it cannot read an R object.
    ///
    /// It chooses the store config as format.md 7.2.6 says. In a sealed store it checks that
    /// the public part of the read key in the config is the one of `keys`. The reader does not
    /// link the crypto crate: `keys` is a [`Keyring`], which `nilperit-crypto` implements.
    pub async fn open(target: T, keys: impl Keyring + 'static) -> Result<Self, VaultError> {
        let config = choose_config(&target, &keys).await?;
        // A store with `none` has no read public key. A sealed store must have the one of the
        // keys (the config decode checks that the field fits the cipher suite).
        if config.essentials.cipher_suite == CipherSuite::Sealed
            && !config
                .essentials
                .read_public_key
                .as_deref()
                .is_some_and(|key| keys.is_read_public_key(key))
        {
            return Err(VaultError::ChangedConfig);
        }
        Ok(Self {
            target,
            config,
            keys: Box::new(keys),
        })
    }

    /// Opens a journal (the cipher suite `none`): a store with no key. A sealed store is refused,
    /// because nothing can check its MAC.
    pub async fn open_journal(target: T) -> Result<Self, VaultError> {
        Self::open(target, crate::NoKeys).await
    }

    /// Opens a pack of the vault (format.md 6.7.5, steps 1 to 4).
    pub async fn open_pack(&self, name: PackName) -> Result<Pack, PackOpenError> {
        Pack::open(&self.target, name, Some(&*self.keys)).await
    }

    /// Reads an object of a pack and returns its stored bytes (format.md 6.7.5,
    /// step 5). `object_type` is the type that the caller expects.
    pub async fn read_object(
        &self,
        pack: &Pack,
        id: &ObjectId,
        object_type: u32,
    ) -> Result<Vec<u8>, ObjectReadError> {
        pack.read_object(&self.target, id, object_type, &*self.keys)
            .await
    }

    pub(crate) fn keys(&self) -> &dyn Keyring {
        &*self.keys
    }

    pub(crate) fn target(&self) -> &T {
        &self.target
    }

    /// The vault config that the reader uses.
    pub fn config(&self) -> &VaultConfig {
        &self.config
    }
}

/// Reads both config files and returns the valid one with the highest sequence.
async fn choose_config<T: Target>(
    target: &T,
    keys: &dyn Keyring,
) -> Result<VaultConfig, VaultError> {
    let mut valid: Vec<(VaultConfig, Vec<u8>)> = Vec::new();
    for path in [CONFIG_A, CONFIG_B] {
        let file = match target.read(path).await {
            Ok(file) => file,
            Err(TargetError::NotFound) => continue,
            Err(e) => return Err(e.into()),
        };
        if let Some(entry) = check_config_file(&file, keys)? {
            valid.push(entry);
        }
    }
    let mut best: Option<(VaultConfig, Vec<u8>)> = None;
    for (config, bytes) in valid {
        best = match best {
            None => Some((config, bytes)),
            Some((best_config, best_bytes)) => {
                if config.sequence > best_config.sequence {
                    Some((config, bytes))
                } else if config.sequence == best_config.sequence && bytes != best_bytes {
                    return Err(VaultError::ChangedConfig);
                } else {
                    Some((best_config, best_bytes))
                }
            }
        };
    }
    best.map(|(config, _)| config)
        .ok_or(VaultError::NoValidConfig)
}

/// Checks one config file. A file that is too large, whose MAC or check value is not correct,
/// or that does not decode is ignored (`None`). A file that is authentic but newer or uses an
/// unknown algorithm stops the reader (format.md 7.2.4).
///
/// The cipher suite is in the map, so the reader reads the map first. It trusts the map for
/// nothing but the cipher suite and the format version (format.md 7.2.4): it then checks the
/// MAC (a sealed store) or the check value (a store with `none`) before it uses the config.
/// When the map names a version or an algorithm that this code does not know, the suite is
/// not known either, so a valid MAC or a valid check value stops the reader.
fn check_config_file(
    file: &[u8],
    keys: &dyn Keyring,
) -> Result<Option<(VaultConfig, Vec<u8>)>, VaultError> {
    let Ok((map, value)) = split_config_file(file) else {
        return Ok(None);
    };
    let mac_ok = || keys.verify_config(map, &value);
    let check_ok = || plain_check_value(map) == value;
    let stop_when_authentic = |error: VaultError| {
        if mac_ok() || check_ok() {
            Err(error)
        } else {
            Ok(None)
        }
    };
    match VaultConfig::decode(map) {
        Ok(config) => {
            let authentic = match config.essentials.cipher_suite {
                CipherSuite::Sealed => mac_ok(),
                CipherSuite::None => check_ok(),
            };
            Ok(authentic.then(|| (config, file.to_vec())))
        }
        Err(ObjectError::NewerFormat(v)) => stop_when_authentic(VaultError::NewerFormat(v)),
        Err(ObjectError::UnknownAlgorithm) => stop_when_authentic(VaultError::UnknownAlgorithm),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_target::MemoryTarget;
    use crate::test_util::{block_on, config, file_with_key};
    use alloc::string::ToString;
    use alloc::vec;
    use nilperit_crypto::{Keys, RootSeed};

    const SEED: [u8; 32] = [7; 32];

    fn seed() -> RootSeed {
        RootSeed::from_bytes(SEED)
    }

    fn file(config: &VaultConfig) -> Vec<u8> {
        file_with_key(config, &seed())
    }

    fn target(a: Option<Vec<u8>>, b: Option<Vec<u8>>) -> MemoryTarget {
        let target = MemoryTarget::new();
        if let Some(a) = a {
            target.insert(CONFIG_A, a);
        }
        if let Some(b) = b {
            target.insert(CONFIG_B, b);
        }
        target
    }

    fn open(target: MemoryTarget) -> Result<Vault<MemoryTarget>, VaultError> {
        block_on(Vault::open(
            target,
            nilperit_crypto::Keys::from_seed(&seed()),
        ))
    }

    #[test]
    fn opens_a_vault_with_two_equal_copies() {
        let file = file(&config(&seed(), 1, 1));
        let vault = open(target(Some(file.clone()), Some(file))).unwrap();
        assert_eq!(vault.config().sequence, 1);
        assert_eq!(vault.config().chunking_profiles.len(), 1);
    }

    #[test]
    fn uses_the_copy_with_the_highest_sequence() {
        let old = file(&config(&seed(), 1, 1));
        let new = file(&config(&seed(), 2, 1));
        // After a crash, either copy can be the newer one.
        assert_eq!(
            open(target(Some(old.clone()), Some(new.clone())))
                .unwrap()
                .config()
                .sequence,
            2
        );
        assert_eq!(
            open(target(Some(new), Some(old)))
                .unwrap()
                .config()
                .sequence,
            2
        );
    }

    #[test]
    fn ignores_a_copy_that_is_missing() {
        let file = file(&config(&seed(), 1, 1));
        assert!(open(target(None, Some(file.clone()))).is_ok());
        assert!(open(target(Some(file), None)).is_ok());
    }

    #[test]
    fn ignores_a_copy_whose_mac_is_not_correct() {
        let good = file(&config(&seed(), 1, 1));
        let mut bad = file(&config(&seed(), 9, 1));
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let vault = open(target(Some(bad), Some(good))).unwrap();
        assert_eq!(vault.config().sequence, 1);
    }

    #[test]
    fn ignores_a_copy_that_another_key_authenticated() {
        let other = RootSeed::from_bytes([8; 32]);
        let foreign = file_with_key(&config(&other, 9, 1), &other);
        let good = file(&config(&seed(), 1, 1));
        let vault = open(target(Some(foreign), Some(good))).unwrap();
        assert_eq!(vault.config().sequence, 1);
    }

    #[test]
    fn ignores_a_copy_that_is_damaged_or_too_short() {
        let good = file(&config(&seed(), 1, 1));
        let vault = open(target(Some(vec![1, 2, 3]), Some(good.clone()))).unwrap();
        assert_eq!(vault.config().sequence, 1);
        let huge = vec![0; 2 * 1024 * 1024];
        assert!(open(target(Some(huge), Some(good))).is_ok());
    }

    #[test]
    fn stops_when_no_copy_is_valid() {
        assert!(matches!(
            open(target(None, None)),
            Err(VaultError::NoValidConfig)
        ));
        let mut bad = file(&config(&seed(), 1, 1));
        bad[0] ^= 0xff;
        assert!(matches!(
            open(target(Some(bad), None)),
            Err(VaultError::NoValidConfig)
        ));
    }

    #[test]
    fn stops_when_two_valid_copies_with_the_same_sequence_differ() {
        let a = file(&config(&seed(), 3, 1));
        let b = file(&config(&seed(), 3, 2));
        assert!(matches!(
            open(target(Some(a), Some(b))),
            Err(VaultError::ChangedConfig)
        ));
    }

    #[test]
    fn stops_when_the_read_public_key_is_not_the_one_of_the_phrase() {
        let other = RootSeed::from_bytes([8; 32]);
        // The MAC is right, but the config names the read key of another seed.
        let changed = file(&config(&other, 1, 1));
        assert!(matches!(
            open(target(Some(changed.clone()), Some(changed))),
            Err(VaultError::ChangedConfig)
        ));
    }

    #[test]
    fn stops_on_a_newer_format_version() {
        let mut newer = config(&seed(), 1, 1);
        newer.essentials.format_version = 1;
        let file = file(&newer);
        // The newer copy is authentic, so the reader stops, even though the other
        // copy is valid.
        let old = self::file(&config(&seed(), 1, 1));
        assert!(matches!(
            open(target(Some(old), Some(file))),
            Err(VaultError::NewerFormat(1))
        ));
    }

    #[test]
    fn stops_on_an_unknown_algorithm() {
        let mut unknown = config(&seed(), 1, 1);
        unknown.essentials.hash = "sha-256".to_string();
        assert!(matches!(
            open(target(Some(file(&unknown)), None)),
            Err(VaultError::UnknownAlgorithm)
        ));
    }

    // ---- A journal: the cipher suite `none`

    use crate::test_util::{plain_config, plain_config_file};

    fn plain_file(sequence: u64, id: u8) -> Vec<u8> {
        plain_config_file(&plain_config(sequence, id))
    }

    #[test]
    fn opens_a_journal_whose_config_has_a_check_value_and_no_read_public_key() {
        let file = plain_file(1, 1);
        let vault = open(target(Some(file.clone()), Some(file))).unwrap();
        assert_eq!(
            vault.config().essentials.cipher_suite,
            nilperit_format::CipherSuite::None
        );
        assert_eq!(vault.config().essentials.read_public_key, None);
        // The config does not belong to a seed: another seed opens it as well.
        let other = RootSeed::from_bytes([8; 32]);
        assert!(
            block_on(Vault::open(
                target(Some(plain_file(1, 1)), None),
                Keys::from_seed(&other)
            ))
            .is_ok()
        );
    }

    #[test]
    fn a_journal_uses_the_copy_with_the_highest_sequence_and_ignores_a_damaged_copy() {
        let mut damaged = plain_file(9, 1);
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        let vault = open(target(Some(damaged), Some(plain_file(2, 1)))).unwrap();
        assert_eq!(vault.config().sequence, 2);
        // A change in the map is found by the check value as well.
        let mut changed = plain_file(9, 1);
        changed[3] ^= 1;
        let vault = open(target(Some(changed), Some(plain_file(1, 1)))).unwrap();
        assert_eq!(vault.config().sequence, 1);
        // Two valid copies with the same sequence that differ are an error, as in a vault.
        assert!(matches!(
            open(target(Some(plain_file(3, 1)), Some(plain_file(3, 2)))),
            Err(VaultError::ChangedConfig)
        ));
    }

    #[test]
    fn the_value_at_the_end_must_be_the_one_of_the_cipher_suite() {
        // A config with `none` that ends with a MAC, and a sealed config that ends with a
        // check value: neither is accepted (format.md 3.3.8).
        let plain_with_mac = file_with_key(&plain_config(1, 1), &seed());
        assert!(matches!(
            open(target(Some(plain_with_mac), None)),
            Err(VaultError::NoValidConfig)
        ));
        let sealed = config(&seed(), 1, 1);
        let sealed_with_check = plain_config_file(&sealed);
        assert!(matches!(
            open(target(Some(sealed_with_check), None)),
            Err(VaultError::NoValidConfig)
        ));
    }

    #[test]
    fn a_journal_stops_on_a_newer_format_version_only_when_the_check_value_is_right() {
        let mut newer = plain_config(1, 1);
        newer.essentials.format_version = 1;
        let good = plain_config_file(&newer);
        assert!(matches!(
            open(target(Some(plain_file(1, 1)), Some(good.clone()))),
            Err(VaultError::NewerFormat(1))
        ));
        let mut bad = good;
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open(target(Some(plain_file(1, 1)), Some(bad))).is_ok());
    }

    #[test]
    fn a_failing_target_is_an_error_not_a_missing_file() {
        struct Failing;
        impl Target for Failing {
            async fn len(&self, _: &str) -> Result<u64, TargetError> {
                Err(TargetError::Other("disk".to_string()))
            }
            async fn read_range(
                &self,
                _: &str,
                _: core::ops::Range<u64>,
            ) -> Result<Vec<u8>, TargetError> {
                Err(TargetError::Other("disk".to_string()))
            }
            async fn read(&self, _: &str) -> Result<Vec<u8>, TargetError> {
                Err(TargetError::Other("disk".to_string()))
            }
            async fn list(&self, _: &str) -> Result<Vec<alloc::string::String>, TargetError> {
                Err(TargetError::Other("disk".to_string()))
            }
        }
        assert!(matches!(
            block_on(Vault::open(
                Failing,
                nilperit_crypto::Keys::from_seed(&seed())
            )),
            Err(VaultError::Target(TargetError::Other(_)))
        ));
    }

    fn node_keys(seed: &RootSeed) -> Keys {
        Keys::for_node(seed.writer_key(), seed.read_key().public_key())
    }

    #[test]
    fn a_node_opens_the_vault_without_the_read_key() {
        let file = file(&config(&seed(), 1, 1));
        let target = target(Some(file.clone()), Some(file));
        let vault = block_on(Vault::open(target, node_keys(&seed()))).unwrap();
        assert_eq!(vault.config().sequence, 1);
    }

    #[test]
    fn a_node_checks_the_read_public_key_of_the_vault_config() {
        // The config is authentic, but names the read key of another seed.
        let other = RootSeed::from_bytes([8; 32]);
        let file = file(&config(&other, 1, 1));
        let target = target(Some(file.clone()), Some(file));
        assert!(matches!(
            block_on(Vault::open(target, node_keys(&seed()))),
            Err(VaultError::ChangedConfig)
        ));
    }

    #[test]
    fn an_owner_has_the_read_key_and_its_public_part() {
        let file = file(&config(&seed(), 1, 1));
        let vault = open(target(Some(file.clone()), Some(file))).unwrap();
        assert!(
            vault
                .keys()
                .is_read_public_key(&seed().read_key().public_key().to_bytes())
        );
        assert!(!vault.keys().is_read_public_key(&[0; 32]));
    }
}
