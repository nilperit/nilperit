//! The store config (format.md 7.2) and the essential fields that a snapshot
//! header repeats (format.md 5.9.1). The names in the code still say "vault": the rename to
//! "store" is a later step of the roadmap.
//!
//! A config file is the bytes of one deterministic CBOR map followed by a value of 32 bytes:
//! a MAC in a sealed store, and a check value (a BLAKE3 hash of the map) in a store with the
//! cipher suite `none`. This module reads and writes the map and splits the file. It does not
//! make or check the MAC: that needs keys, which are in `nilperit-crypto`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::canonical;
use crate::content_object::ObjectError;
use crate::envelope::EnvelopeError;
use crate::fields::{
    Fields, read_array, read_bytes, read_text, read_u32, read_u64, write_array, write_bytes,
    write_map, write_text, write_u64,
};
use crate::ids::VaultId;
use crate::pack::{CipherSuite, FORMAT_VERSION, HASH_BLAKE3, MAX_OBJECT_SIZE};

/// The largest allowed config file, in bytes (format.md 7.2.1).
pub const MAX_CONFIG_SIZE: usize = 1 << 20;
/// The size of the MAC or the check value at the end of a config file.
pub const MAC_SIZE: usize = 32;

const KEY_FORMAT_VERSION: u64 = 1;
const KEY_SEQUENCE: u64 = 2;
const KEY_VAULT_ID: u64 = 3;
const KEY_CIPHER_SUITE: u64 = 4;
const KEY_HASH: u64 = 5;
const KEY_READ_PUBLIC_KEY: u64 = 6;
const KEY_PROFILES: u64 = 7;

/// The fields that the vault config and every snapshot header have (format.md 7.2.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultEssentials {
    /// The format version of the vault.
    pub format_version: u32,
    /// The vault ID.
    pub vault_id: VaultId,
    /// The cipher suite of all packs of the store.
    pub cipher_suite: CipherSuite,
    /// The name of the hash algorithm.
    pub hash: String,
    /// The public part of the read key. A sealed store has it, and a store with `none` does
    /// not (format.md 7.2.2).
    pub read_public_key: Option<Vec<u8>>,
}

impl VaultEssentials {
    /// The fields with the numbers of the vault config map, in ascending order.
    pub(crate) fn fields(&self) -> Vec<(u64, Vec<u8>)> {
        let mut fields = alloc::vec![
            (
                KEY_FORMAT_VERSION,
                write_u64(u64::from(self.format_version))
            ),
            (KEY_VAULT_ID, write_bytes(self.vault_id.as_bytes())),
            (KEY_CIPHER_SUITE, write_text(self.cipher_suite.name())),
            (KEY_HASH, write_text(&self.hash)),
        ];
        if let Some(key) = &self.read_public_key {
            fields.push((KEY_READ_PUBLIC_KEY, write_bytes(key)));
        }
        fields
    }

    /// The map that a snapshot header contains (format.md 5.9.1).
    pub(crate) fn encode_map(&self) -> Vec<u8> {
        write_map(&self.fields())
    }

    /// Reads the essential fields from the fields of a map. Rejects a format
    /// version that is newer than this code, an unknown cipher suite or hash name, and a
    /// read public key that does not fit the cipher suite (a sealed store has one, and a
    /// store with `none` has none).
    pub(crate) fn read(fields: &Fields<'_>) -> Result<Self, ObjectError> {
        let format_version = read_u32(fields.require(KEY_FORMAT_VERSION)?, KEY_FORMAT_VERSION)?;
        if format_version > FORMAT_VERSION {
            return Err(ObjectError::NewerFormat(format_version));
        }
        let suite = read_text(fields.require(KEY_CIPHER_SUITE)?, KEY_CIPHER_SUITE)?;
        let hash = read_text(fields.require(KEY_HASH)?, KEY_HASH)?;
        let cipher_suite = CipherSuite::from_name(&suite).ok_or(ObjectError::UnknownAlgorithm)?;
        if hash != HASH_BLAKE3 {
            return Err(ObjectError::UnknownAlgorithm);
        }
        let read_public_key = fields
            .get(KEY_READ_PUBLIC_KEY)
            .map(|raw| read_bytes(raw, KEY_READ_PUBLIC_KEY))
            .transpose()?;
        match (cipher_suite, &read_public_key) {
            (CipherSuite::Sealed, None) => {
                return Err(ObjectError::MissingField(KEY_READ_PUBLIC_KEY));
            }
            (CipherSuite::None, Some(_)) => {
                return Err(ObjectError::Rule(
                    "a store with `none` has a read public key",
                ));
            }
            _ => {}
        }
        Ok(Self {
            format_version,
            vault_id: VaultId::from_bytes(read_array(fields.require(KEY_VAULT_ID)?, KEY_VAULT_ID)?),
            cipher_suite,
            hash,
            read_public_key,
        })
    }

    /// Reads the map of a snapshot header.
    pub(crate) fn decode_map(raw: &[u8], key: u64) -> Result<Self, ObjectError> {
        Self::read(&Fields::of_map(raw, key)?)
    }
}

/// One chunking profile (format.md 5.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkingProfile {
    /// The ID of the chunking profile. It is not 0.
    pub id: u32,
    /// The name of the chunking algorithm.
    pub algorithm: String,
    /// The minimum size of a chunk, in bytes.
    pub min_size: u32,
    /// The average size of a chunk, in bytes.
    pub avg_size: u32,
    /// The maximum size of a chunk, in bytes.
    pub max_size: u32,
}

/// The vault config (format.md 7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultConfig {
    /// The essential fields.
    pub essentials: VaultEssentials,
    /// The config sequence. It is 1 when NilPerit creates the vault.
    pub sequence: u64,
    /// The table of chunking profiles. Only new profiles are added at the end
    /// (format.md 5.2.2).
    pub chunking_profiles: Vec<ChunkingProfile>,
}

impl VaultConfig {
    /// Encodes the map of the vault config. The MAC is not part of it.
    pub fn encode(&self) -> Result<Vec<u8>, ObjectError> {
        self.check()?;
        let profiles: Vec<Vec<u8>> = self
            .chunking_profiles
            .iter()
            .map(|p| {
                write_array(&[
                    write_u64(u64::from(p.id)),
                    write_text(&p.algorithm),
                    write_u64(u64::from(p.min_size)),
                    write_u64(u64::from(p.avg_size)),
                    write_u64(u64::from(p.max_size)),
                ])
            })
            .collect();
        let mut fields = self.essentials.fields();
        fields.push((KEY_SEQUENCE, write_u64(self.sequence)));
        fields.sort_by_key(|(key, _)| *key);
        fields.push((KEY_PROFILES, write_array(&profiles)));
        let bytes = write_map(&fields);
        if bytes.len() + MAC_SIZE > MAX_CONFIG_SIZE {
            return Err(ObjectError::Rule("config is larger than the limit"));
        }
        Ok(bytes)
    }

    /// Decodes the map of a vault config. `map` is the config file without its MAC.
    ///
    /// Ignores unknown keys (format.md 4.5). Rejects a format version that is
    /// newer than this code.
    pub fn decode(map: &[u8]) -> Result<Self, ObjectError> {
        canonical::check(map).map_err(|e| ObjectError::Envelope(EnvelopeError::NotCanonical(e)))?;
        let fields = Fields::of_map(map, 0)?;
        let essentials = VaultEssentials::read(&fields)?;
        let sequence = read_u64(fields.require(KEY_SEQUENCE)?, KEY_SEQUENCE)?;
        let chunking_profiles = read_profiles(fields.require(KEY_PROFILES)?)?;
        let config = Self {
            essentials,
            sequence,
            chunking_profiles,
        };
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), ObjectError> {
        if self.sequence == 0 {
            return Err(ObjectError::Rule("config sequence is 0"));
        }
        let mut ids: Vec<u32> = self.chunking_profiles.iter().map(|p| p.id).collect();
        if ids.contains(&0) {
            return Err(ObjectError::Rule("chunking profile ID 0 is not used"));
        }
        ids.sort_unstable();
        if ids.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(ObjectError::Rule("chunking profile ID occurs twice"));
        }
        // A chunk is an object, and a reader rejects an object above the limit (6.7.6).
        if self
            .chunking_profiles
            .iter()
            .any(|p| p.max_size > MAX_OBJECT_SIZE)
        {
            return Err(ObjectError::Rule(
                "a chunking profile has a maximum size above the limit of an object",
            ));
        }
        Ok(())
    }
}

fn read_profiles(raw: &[u8]) -> Result<Vec<ChunkingProfile>, ObjectError> {
    let bad = |_| ObjectError::BadField(KEY_PROFILES);
    let mut d = minicbor::Decoder::new(raw);
    let count = d
        .array()
        .map_err(bad)?
        .ok_or(ObjectError::BadField(KEY_PROFILES))?;
    let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0).min(raw.len()));
    for _ in 0..count {
        if d.array().map_err(bad)? != Some(5) {
            return Err(ObjectError::BadField(KEY_PROFILES));
        }
        out.push(ChunkingProfile {
            id: d.u32().map_err(bad)?,
            algorithm: String::from(d.str().map_err(bad)?),
            min_size: d.u32().map_err(bad)?,
            avg_size: d.u32().map_err(bad)?,
            max_size: d.u32().map_err(bad)?,
        });
    }
    Ok(out)
}

/// Splits a config file into the map and the MAC or check value (format.md 7.2.1).
pub fn split_config_file(file: &[u8]) -> Result<(&[u8], [u8; MAC_SIZE]), ObjectError> {
    if file.len() > MAX_CONFIG_SIZE {
        return Err(ObjectError::Rule("config is larger than the limit"));
    }
    if file.len() <= MAC_SIZE {
        return Err(ObjectError::Rule("config is too short"));
    }
    let (map, mac) = file.split_at(file.len() - MAC_SIZE);
    let mut out = [0u8; MAC_SIZE];
    out.copy_from_slice(mac);
    Ok((map, out))
}

/// Joins the map and the MAC or check value into the bytes of a config file.
pub fn join_config_file(map: &[u8], mac: &[u8; MAC_SIZE]) -> Result<Vec<u8>, ObjectError> {
    if map.len() + MAC_SIZE > MAX_CONFIG_SIZE {
        return Err(ObjectError::Rule("config is larger than the limit"));
    }
    let mut out = Vec::with_capacity(map.len() + MAC_SIZE);
    out.extend_from_slice(map);
    out.extend_from_slice(mac);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn essentials() -> VaultEssentials {
        VaultEssentials {
            format_version: 0,
            vault_id: VaultId::from_bytes([0x11; 16]),
            cipher_suite: CipherSuite::Sealed,
            hash: String::from("blake3"),
            read_public_key: Some(vec![9; 1216]),
        }
    }

    fn plain_essentials() -> VaultEssentials {
        VaultEssentials {
            cipher_suite: CipherSuite::None,
            read_public_key: None,
            ..essentials()
        }
    }

    fn profile(id: u32) -> ChunkingProfile {
        ChunkingProfile {
            id,
            algorithm: String::from("fixed"),
            min_size: 0,
            avg_size: 0,
            max_size: 3,
        }
    }

    fn config() -> VaultConfig {
        VaultConfig {
            essentials: essentials(),
            sequence: 3,
            chunking_profiles: vec![profile(1), profile(2), profile(40)],
        }
    }

    // A raw config map with the given sequence and profile table.
    fn raw_map(essentials: &VaultEssentials, sequence: u64, profiles: &[Vec<u8>]) -> Vec<u8> {
        let mut fields = essentials.fields();
        fields.push((KEY_SEQUENCE, write_u64(sequence)));
        fields.sort_by_key(|(k, _)| *k);
        fields.push((KEY_PROFILES, write_array(profiles)));
        write_map(&fields)
    }

    fn raw_profile(id: u64) -> Vec<u8> {
        write_array(&[
            write_u64(id),
            write_text("none"),
            write_u64(0),
            write_u64(0),
            write_u64(10),
        ])
    }

    #[test]
    fn round_trip() {
        let bytes = config().encode().unwrap();
        assert_eq!(VaultConfig::decode(&bytes).unwrap(), config());
        let empty = VaultConfig {
            chunking_profiles: Vec::new(),
            ..config()
        };
        assert_eq!(
            VaultConfig::decode(&empty.encode().unwrap()).unwrap(),
            empty
        );
        // A real read public key of 1216 bytes fits easily.
        assert!(bytes.len() < 1500);
    }

    #[test]
    fn encode_rejects_a_sequence_of_zero_and_bad_profile_ids() {
        let rule = |c: VaultConfig| matches!(c.encode(), Err(ObjectError::Rule(_)));
        assert!(rule(VaultConfig {
            sequence: 0,
            ..config()
        }));
        assert!(rule(VaultConfig {
            chunking_profiles: vec![profile(0)],
            ..config()
        }));
        assert!(rule(VaultConfig {
            chunking_profiles: vec![profile(2), profile(2)],
            ..config()
        }));
    }

    #[test]
    fn decode_rejects_a_sequence_of_zero_and_bad_profile_ids() {
        let rule = |map: Vec<u8>| matches!(VaultConfig::decode(&map), Err(ObjectError::Rule(_)));
        assert!(!rule(raw_map(&essentials(), 1, &[raw_profile(1)])));
        assert!(rule(raw_map(&essentials(), 0, &[raw_profile(1)])));
        assert!(rule(raw_map(&essentials(), 1, &[raw_profile(0)])));
        assert!(rule(raw_map(
            &essentials(),
            1,
            &[raw_profile(5), raw_profile(5)]
        )));
    }

    #[test]
    fn a_chunk_cannot_be_larger_than_an_object_may_be() {
        let with_max = |max_size: u32| ChunkingProfile {
            max_size,
            ..profile(1)
        };
        let rule = |c: VaultConfig| matches!(c.encode(), Err(ObjectError::Rule(_)));
        // The limit itself is fine, one byte more is not.
        let at_limit = VaultConfig {
            chunking_profiles: vec![with_max(MAX_OBJECT_SIZE)],
            ..config()
        };
        assert!(!rule(at_limit.clone()));
        assert_eq!(
            VaultConfig::decode(&at_limit.encode().unwrap()).unwrap(),
            at_limit
        );
        assert!(rule(VaultConfig {
            chunking_profiles: vec![with_max(MAX_OBJECT_SIZE + 1)],
            ..config()
        }));
        assert!(rule(VaultConfig {
            chunking_profiles: vec![with_max(u32::MAX)],
            ..config()
        }));
        // A config that someone else wrote is rejected in the same way.
        let raw = write_array(&[
            write_u64(1),
            write_text("fixed"),
            write_u64(0),
            write_u64(0),
            write_u64(u64::from(MAX_OBJECT_SIZE) + 1),
        ]);
        assert!(matches!(
            VaultConfig::decode(&raw_map(&essentials(), 1, &[raw])),
            Err(ObjectError::Rule(_))
        ));
    }

    #[test]
    fn decode_rejects_a_newer_version_and_unknown_algorithms() {
        let mut newer = essentials();
        newer.format_version = 1;
        assert_eq!(
            VaultConfig::decode(&raw_map(&newer, 1, &[])),
            Err(ObjectError::NewerFormat(1))
        );
        // A cipher suite that this code does not know. The raw map puts the name in the field.
        let mut fields = essentials().fields();
        fields.retain(|(key, _)| *key != KEY_CIPHER_SUITE);
        fields.push((KEY_CIPHER_SUITE, write_text("aes-gcm")));
        fields.push((KEY_SEQUENCE, write_u64(1)));
        fields.sort_by_key(|(k, _)| *k);
        fields.push((KEY_PROFILES, write_array(&[])));
        assert_eq!(
            VaultConfig::decode(&write_map(&fields)),
            Err(ObjectError::UnknownAlgorithm)
        );
        let mut hash = essentials();
        hash.hash = String::from("sha256");
        assert_eq!(
            VaultConfig::decode(&raw_map(&hash, 1, &[])),
            Err(ObjectError::UnknownAlgorithm)
        );
    }

    #[test]
    fn the_read_public_key_must_fit_the_cipher_suite() {
        // A sealed store without a read public key, and a store with `none` that has one.
        let sealed_without = VaultEssentials {
            read_public_key: None,
            ..essentials()
        };
        assert_eq!(
            VaultConfig::decode(&raw_map(&sealed_without, 1, &[])),
            Err(ObjectError::MissingField(KEY_READ_PUBLIC_KEY))
        );
        let plain_with = VaultEssentials {
            cipher_suite: CipherSuite::None,
            ..essentials()
        };
        assert!(matches!(
            VaultConfig::decode(&raw_map(&plain_with, 1, &[])),
            Err(ObjectError::Rule(_))
        ));
        // The same two rules for the essentials that a snapshot header repeats.
        let map = sealed_without.encode_map();
        assert!(VaultEssentials::decode_map(&map, 9).is_err());
    }

    #[test]
    fn a_config_of_a_store_with_none_round_trips() {
        let config = VaultConfig {
            essentials: plain_essentials(),
            ..config()
        };
        let bytes = config.encode().unwrap();
        assert_eq!(VaultConfig::decode(&bytes).unwrap(), config);
        // No read public key: the map is small.
        assert!(bytes.len() < 100);
    }

    #[test]
    fn decode_rejects_bad_maps_and_missing_fields() {
        // Not deterministic CBOR: keys out of order, trailing bytes.
        assert!(matches!(
            VaultConfig::decode(&[0xa2, 0x02, 0x00, 0x01, 0x00]),
            Err(ObjectError::Envelope(EnvelopeError::NotCanonical(_)))
        ));
        let mut trailing = config().encode().unwrap();
        trailing.push(0);
        assert!(matches!(
            VaultConfig::decode(&trailing),
            Err(ObjectError::Envelope(EnvelopeError::NotCanonical(_)))
        ));
        // Not a map.
        assert_eq!(VaultConfig::decode(&[0x80]), Err(ObjectError::BadField(0)));
        // A missing field (no profile table).
        let mut fields = essentials().fields();
        fields.push((KEY_SEQUENCE, write_u64(1)));
        fields.sort_by_key(|(k, _)| *k);
        assert_eq!(
            VaultConfig::decode(&write_map(&fields)),
            Err(ObjectError::MissingField(KEY_PROFILES))
        );
        // A profile with 4 items, and a size that does not fit in 32 bits.
        let four = write_array(&[write_array(&[
            write_u64(1),
            write_text("a"),
            write_u64(0),
            write_u64(0),
        ])]);
        assert_eq!(
            VaultConfig::decode(&raw_map(&essentials(), 1, &[four])),
            Err(ObjectError::BadField(KEY_PROFILES))
        );
        let big = write_array(&[
            write_u64(1),
            write_text("a"),
            write_u64(0),
            write_u64(0),
            write_u64(1 << 32),
        ]);
        assert_eq!(
            VaultConfig::decode(&raw_map(&essentials(), 1, &[big])),
            Err(ObjectError::BadField(KEY_PROFILES))
        );
    }

    #[test]
    fn unknown_keys_are_ignored() {
        let mut fields = essentials().fields();
        fields.push((KEY_SEQUENCE, write_u64(1)));
        fields.sort_by_key(|(k, _)| *k);
        fields.push((KEY_PROFILES, write_array(&[])));
        fields.push((99, write_text("future")));
        assert!(VaultConfig::decode(&write_map(&fields)).is_ok());
    }

    #[test]
    fn config_file_split_and_join() {
        let map = config().encode().unwrap();
        let mac = [0xab; MAC_SIZE];
        let file = join_config_file(&map, &mac).unwrap();
        let (split_map, split_mac) = split_config_file(&file).unwrap();
        assert_eq!(split_map, map);
        assert_eq!(split_mac, mac);

        // Too short: the MAC alone, or less.
        assert!(split_config_file(&[]).is_err());
        assert!(split_config_file(&[0; MAC_SIZE]).is_err());
        assert!(split_config_file(&[0; MAC_SIZE + 1]).is_ok());
        // The limit of 1 MiB.
        assert!(split_config_file(&vec![0; MAX_CONFIG_SIZE]).is_ok());
        assert!(split_config_file(&vec![0; MAX_CONFIG_SIZE + 1]).is_err());
        assert!(join_config_file(&vec![0; MAX_CONFIG_SIZE - MAC_SIZE + 1], &mac).is_err());
    }
}
