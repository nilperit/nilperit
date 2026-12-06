//! Test helpers. The library has no async runtime and no writer, so tests drive
//! futures by hand and build packs with a small builder.

use alloc::string::ToString;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use nilperit_crypto::{
    AeadKey, DedupKey, ReadKey, RootSeed, WriterKey, config_mac, encrypt, seal_pack_key,
};
use nilperit_format::pack::{CipherSuite, FOOTER_SIZE, HASH_BLAKE3, check_value};
use nilperit_format::{
    ChunkingProfile, Compression, DeltaEntry, Footer, Header, KeyClass, ObjectId, ObjectTable,
    ObjectTableEntry, PackClass, PackName, SnapshotHeader, SnapshotId, SourceId, Trailer,
    VaultConfig, VaultEssentials, VaultId, join_config_file, plain_check_value,
};
use x_wing::kem::common::rand_core::{TryCryptoRng, TryRng};

/// Runs a future to completion. It only works for futures that never wait for
/// something outside the future, which is true for the in-memory target.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the future waits for something that never happens"),
    }
}

/// A deterministic random number generator. NOT secure: only for tests.
pub struct TestRng(pub u64);

impl TestRng {
    // SplitMix64.
    fn step(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok((self.step() >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.step())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.step().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}

/// An object to put in a test pack. The `claim_*` fields let a test write an
/// object table that is wrong on purpose.
#[derive(Clone)]
pub struct TestObject {
    pub object_type: u32,
    pub key_class: KeyClass,
    /// How the builder stores the bytes.
    pub compression: Compression,
    pub stored: Vec<u8>,
    /// The object ID in the table, when it is not the real one.
    pub claim_id: Option<ObjectId>,
    /// The compression name in the table, when it is not the real one.
    pub claim_compression: Option<Compression>,
    /// The unpacked size in the table, when it is not the real one.
    pub claim_unpacked_size: Option<u32>,
}

impl TestObject {
    pub fn new(
        object_type: u32,
        key_class: KeyClass,
        compression: Compression,
        stored: &[u8],
    ) -> Self {
        Self {
            object_type,
            key_class,
            compression,
            stored: stored.to_vec(),
            claim_id: None,
            claim_compression: None,
            claim_unpacked_size: None,
        }
    }
}

/// The keys that a test pack uses.
pub struct TestKeys {
    pub writer: WriterKey,
    pub read: ReadKey,
    pub dedup: DedupKey,
}

impl TestKeys {
    pub fn new(seed: u8) -> Self {
        Self {
            writer: WriterKey::from_bytes([seed; 32]),
            read: ReadKey::from_seed([seed.wrapping_add(1); 32]),
            dedup: DedupKey::from_bytes([seed.wrapping_add(2); 32]),
        }
    }

    /// The keys that a vault with this root seed has.
    pub fn from_seed(seed: &RootSeed) -> Self {
        Self {
            writer: seed.writer_key(),
            read: seed.read_key(),
            dedup: seed.dedup_key(),
        }
    }

    pub fn keys(&self) -> nilperit_crypto::Keys {
        nilperit_crypto::Keys::new(
            WriterKey::from_bytes(*self.writer.as_bytes()),
            ReadKey::from_seed(*self.read.as_bytes()),
            &self.dedup,
        )
    }
}

/// Builds a sealed pack as format.md 6.7 describes. Returns the bytes and the object ID
/// of each object, in order.
pub fn build_pack(keys: &TestKeys, objects: &[TestObject]) -> (Vec<u8>, Vec<ObjectId>) {
    build_pack_with(CipherSuite::Sealed, keys, objects)
}

/// Builds a pack with this cipher suite. In a pack with `none`, the keys only make the
/// object IDs, and the key class of each object is not stored.
pub fn build_pack_with(
    suite: CipherSuite,
    keys: &TestKeys,
    objects: &[TestObject],
) -> (Vec<u8>, Vec<ObjectId>) {
    let mut rng = TestRng(1);
    let domains = keys.dedup.domain_keys();
    let sealed = suite == CipherSuite::Sealed;
    let any_r = sealed && objects.iter().any(|o| o.key_class == KeyClass::R);

    let header = Header::new(PackClass::Data, suite).encode().unwrap();
    let header_hash = *blake3::hash(&header).as_bytes();
    let pack_key = AeadKey::generate(&mut rng);
    let seal = if any_r {
        seal_pack_key(&keys.read.public_key(), &pack_key, &header_hash, &mut rng).unwrap()
    } else {
        Vec::new()
    };

    let mut body = Vec::new();
    let mut entries = Vec::new();
    let mut ids = Vec::new();
    for object in objects {
        let real_id = ObjectId::from_bytes(domains.object_id(object.object_type, &object.stored));
        ids.push(real_id);
        let id = object.claim_id.unwrap_or(real_id);
        let compressed = match object.compression {
            Compression::None => object.stored.clone(),
            Compression::Deflate => miniz_oxide::deflate::compress_to_vec(&object.stored, 6),
        };
        let packed = if sealed {
            let key = match object.key_class {
                KeyClass::R => AeadKey::from_bytes(*pack_key.as_bytes()),
                KeyClass::W => keys.writer.pack_object_key(),
            };
            let mut aad = id.as_bytes().to_vec();
            aad.extend_from_slice(&object.object_type.to_le_bytes());
            encrypt(&key, &aad, &compressed, &mut rng).unwrap()
        } else {
            compressed
        };
        entries.push(ObjectTableEntry {
            object_id: id,
            object_type: object.object_type,
            key_class: sealed.then_some(object.key_class),
            offset: (header.len() + body.len()) as u64,
            packed_size: packed.len() as u32,
            compression: object.claim_compression.unwrap_or(object.compression),
            unpacked_size: object
                .claim_unpacked_size
                .unwrap_or(object.stored.len() as u32),
        });
        body.extend_from_slice(&packed);
    }

    let table = ObjectTable { entries }.encode(suite).unwrap();
    let trailer = if sealed {
        let packed_table = encrypt(
            &keys.writer.pack_table_key(),
            &header_hash,
            &table,
            &mut rng,
        )
        .unwrap();
        Trailer::encode_sealed(&seal, &packed_table).unwrap()
    } else {
        Trailer::encode_plain(&table, &check_value(&header, &table)).unwrap()
    };
    let trailer_offset = (header.len() + body.len()) as u64;
    let footer = Footer {
        trailer_offset,
        trailer_size: trailer.len() as u32,
        format_version: 0,
    };

    let mut pack = header;
    pack.extend_from_slice(&body);
    pack.extend_from_slice(&trailer);
    pack.extend_from_slice(&footer.encode());
    debug_assert_eq!(
        pack.len() as u64,
        trailer_offset + trailer.len() as u64 + FOOTER_SIZE as u64
    );
    (pack, ids)
}

/// A sealed vault config for the root seed.
pub fn config(seed: &RootSeed, sequence: u64, vault_id: u8) -> VaultConfig {
    VaultConfig {
        essentials: VaultEssentials {
            format_version: 0,
            vault_id: VaultId::from_bytes([vault_id; 16]),
            cipher_suite: CipherSuite::Sealed,
            hash: HASH_BLAKE3.to_string(),
            read_public_key: Some(seed.read_key().public_key().to_bytes().to_vec()),
        },
        sequence,
        chunking_profiles: alloc::vec![ChunkingProfile {
            id: 1,
            algorithm: "fixed".to_string(),
            min_size: 0,
            avg_size: 0,
            max_size: 262_144,
        }],
    }
}

/// The config of a journal: the cipher suite `none`, and no read public key.
pub fn plain_config(sequence: u64, vault_id: u8) -> VaultConfig {
    let mut config = config(&test_seed(), sequence, vault_id);
    config.essentials.cipher_suite = CipherSuite::None;
    config.essentials.read_public_key = None;
    config
}

/// The bytes of the config file of a journal: the map and its check value.
pub fn plain_config_file(config: &VaultConfig) -> Vec<u8> {
    let map = config.encode().unwrap();
    join_config_file(&map, &plain_check_value(&map)).unwrap()
}

/// The bytes of a config file that `seed` authenticates.
pub fn file_with_key(config: &VaultConfig, seed: &RootSeed) -> Vec<u8> {
    let map = config.encode().unwrap();
    let mac = config_mac(&seed.writer_key().config_mac_key(), &map);
    join_config_file(&map, &mac).unwrap()
}

/// The root seed of the test vaults.
pub fn test_seed() -> RootSeed {
    RootSeed::from_bytes([7; 32])
}

/// The name of a pack: the hash of its bytes.
pub fn pack_name(bytes: &[u8]) -> PackName {
    PackName::from_bytes(*blake3::hash(bytes).as_bytes())
}

/// Opens a vault in memory, with the given packs and extra files. The vault
/// config is valid for `test_seed()` and its vault ID is 1.
pub fn vault_with(
    packs: &[&[u8]],
    files: &[(alloc::string::String, Vec<u8>)],
) -> crate::Vault<crate::MemoryTarget> {
    block_on(crate::Vault::open(
        target_with(packs, files),
        nilperit_crypto::Keys::from_seed(&test_seed()),
    ))
    .unwrap()
}

/// Opens a journal (the cipher suite `none`) in memory, with the given packs and extra files.
/// The keys are still those of `test_seed()`: until step 2 of the roadmap the reader needs the
/// dedup key for the object IDs. The config of the journal has no key.
pub fn journal_with(
    packs: &[&[u8]],
    files: &[(alloc::string::String, Vec<u8>)],
) -> crate::Vault<crate::MemoryTarget> {
    let target = crate::MemoryTarget::new();
    target.insert(
        crate::layout::CONFIG_A,
        plain_config_file(&plain_config(1, 1)),
    );
    for bytes in packs {
        target.insert(&crate::layout::pack_path(&pack_name(bytes)), bytes.to_vec());
    }
    for (path, bytes) in files {
        target.insert(path, bytes.clone());
    }
    block_on(crate::Vault::open(
        target,
        nilperit_crypto::Keys::from_seed(&test_seed()),
    ))
    .unwrap()
}

/// The same vault as `vault_with`, opened as a node opens it: without the read key.
pub fn node_vault_with(
    packs: &[&[u8]],
    files: &[(alloc::string::String, Vec<u8>)],
) -> crate::Vault<crate::MemoryTarget> {
    let seed = test_seed();
    let keys = nilperit_crypto::Keys::for_node(
        seed.writer_key(),
        seed.read_key().public_key(),
        &seed.dedup_key(),
    );
    block_on(crate::Vault::open(target_with(packs, files), keys)).unwrap()
}

fn target_with(packs: &[&[u8]], files: &[(alloc::string::String, Vec<u8>)]) -> crate::MemoryTarget {
    let seed = test_seed();
    let target = crate::MemoryTarget::new();
    target.insert(
        crate::layout::CONFIG_A,
        file_with_key(&config(&seed, 1, 1), &seed),
    );
    for bytes in packs {
        target.insert(&crate::layout::pack_path(&pack_name(bytes)), bytes.to_vec());
    }
    for (path, bytes) in files {
        target.insert(path, bytes.clone());
    }
    target
}

/// A snapshot header of vault 1.
pub fn header(
    source: u8,
    snapshot: u8,
    time: i64,
    entry: ObjectId,
    sequence: u64,
) -> SnapshotHeader {
    SnapshotHeader {
        source_id: SourceId::from_bytes([source; 16]),
        snapshot_id: SnapshotId::from_bytes([snapshot; 16]),
        time,
        item_map_root: None,
        parent_snapshot: None,
        journal_entry: entry,
        journal_sequence: sequence,
        statistics: None,
        vault: config(&test_seed(), 1, 1).essentials,
    }
}

/// The file of a snapshot header: nonce, ciphertext, tag (format.md 3.3.7.1).
pub fn snapshot_file(header: &SnapshotHeader) -> Vec<u8> {
    let key = test_seed().writer_key().snapshot_header_key();
    encrypt(&key, &[], &header.encode().unwrap(), &mut TestRng(5)).unwrap()
}

/// The file of a snapshot header in a journal: the stored bytes and a check value
/// (format.md 3.3.7.3).
pub fn plain_snapshot_file(header: &SnapshotHeader) -> Vec<u8> {
    let mut file = header.encode().unwrap();
    let check = plain_check_value(&file);
    file.extend_from_slice(&check);
    file
}

/// The path and the bytes of a snapshot header file, ready for `vault_with`.
pub fn snapshot_entry(header: &SnapshotHeader) -> (alloc::string::String, Vec<u8>) {
    (
        crate::layout::snapshot_path(&header.snapshot_id),
        snapshot_file(header),
    )
}

/// A delta entry as a pack object (type 5, W, not compressed), and its object ID.
pub fn entry_object(entry: &DeltaEntry) -> (TestObject, ObjectId) {
    let stored = entry.encode().unwrap();
    let id = ObjectId::from_bytes(
        TestKeys::from_seed(&test_seed())
            .dedup
            .domain_keys()
            .object_id(5, &stored),
    );
    (
        TestObject::new(5, KeyClass::W, Compression::None, &stored),
        id,
    )
}

/// An object of any type as a pack object, and its object ID.
pub fn typed_object(
    object_type: u32,
    key_class: KeyClass,
    stored: &[u8],
) -> (TestObject, ObjectId) {
    let id = ObjectId::from_bytes(
        TestKeys::from_seed(&test_seed())
            .dedup
            .domain_keys()
            .object_id(object_type, stored),
    );
    let compression = if key_class == KeyClass::R {
        Compression::Deflate
    } else {
        Compression::None
    };
    (
        TestObject::new(object_type, key_class, compression, stored),
        id,
    )
}
