//! Tests against the test vectors of format.md A.9 (the config of a vault), A.10 (item record,
//! delta entry and snapshot header), A.11 (the writer lock) and A.13 (the config and the snapshot
//! header of a journal). The vectors are the files in `crates/fuzz/vectors`. They were made with
//! other implementations, not with this crate: each type reads its vector and writes it back to
//! exactly the same bytes.

use nilperit_format::pack::CipherSuite;
use nilperit_format::{
    ChunkingProfile, DeltaEntry, HolderId, ItemKey, ItemRecord, LockFile, ObjectId, SnapshotHeader,
    SnapshotId, SourceId, Statistics, StoreConfig, StoreId, join_config_file, plain_check_value,
    split_config_file,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn id(s: &str) -> ObjectId {
    ObjectId::from_bytes(hex(s).try_into().unwrap())
}

// ---- A.9: the config of a vault, and A.13: the config of a journal
const A9_FILE: &str = include_str!("../../fuzz/vectors/a09_5_vault_config_file.hex");
const A13_FILE: &str = include_str!("../../fuzz/vectors/a13_1_1_config_file_journal.hex");

fn profiles() -> [ChunkingProfile; 2] {
    let profile = |id, algorithm: &str, min_size, avg_size, max_size| ChunkingProfile {
        id,
        algorithm: algorithm.into(),
        min_size,
        avg_size,
        max_size,
    };
    [
        profile(1, "fixed", 0, 0, 262144),
        profile(2, "fixed", 0, 0, 2097152),
    ]
}

#[test]
fn a9_vault_config() {
    let file = hex(A9_FILE.trim());
    let (map, _) = split_config_file(&file).unwrap();
    let config = StoreConfig::decode(map).unwrap();
    assert_eq!(config.sequence, 1);
    assert_eq!(config.essentials.format_version, 0);
    assert_eq!(config.essentials.store_id, StoreId::from_bytes([0x11; 16]));
    assert_eq!(config.essentials.cipher_suite, CipherSuite::Sealed);
    assert_eq!(config.essentials.hash, "blake3");
    assert_eq!(
        config.essentials.read_public_key,
        Some((0..32).collect::<Vec<u8>>())
    );
    assert_eq!(config.chunking_profiles, profiles());
    assert_eq!(config.encode().unwrap(), map);
}

#[test]
fn a13_journal_config() {
    let file = hex(A13_FILE.trim());
    let (map, check) = split_config_file(&file).unwrap();
    let config = StoreConfig::decode(map).unwrap();
    assert_eq!(config.sequence, 1);
    assert_eq!(config.essentials.store_id, StoreId::from_bytes([0x11; 16]));
    assert_eq!(config.essentials.cipher_suite, CipherSuite::None);
    assert_eq!(config.essentials.read_public_key, None);
    assert_eq!(config.chunking_profiles, profiles());
    assert_eq!(config.encode().unwrap(), map);
    // The value at the end is the BLAKE3 hash of the map (format.md 3.3.8).
    assert_eq!(check, plain_check_value(map));
}

#[test]
fn config_files_are_the_map_and_the_value_at_the_end() {
    for text in [A9_FILE, A13_FILE] {
        let file = hex(text.trim());
        let (map, value) = split_config_file(&file).unwrap();
        assert_eq!(map.len() + 32, file.len());
        assert_eq!(join_config_file(map, &value).unwrap(), file);
    }
}

// ---- A.10: item record, delta entry, snapshot header
const A10_ITEM: &str = include_str!("../../fuzz/vectors/a10_2_item_record.hex");
const A10_DELTA: &str = include_str!("../../fuzz/vectors/a10_3_delta_entry.hex");
const A10_SNAPSHOT: &str = include_str!("../../fuzz/vectors/a10_4_snapshot_header_vault.hex");
const A13_SNAPSHOT: &str = include_str!("../../fuzz/vectors/a13_2_snapshot_header_journal.hex");
const A10_ITEM_KEY: &str = "ff8c4367cd905911db9170d914a5a0b3754a663d8493ad71cf2d6385955a26f8";
const A10_CONTENT_ID: &str = "844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1";
const A10_ITEM_ID: &str = "668c714a999e827aed49d0a281e1aac1a3439c5965de0a744c3699466f90eea0";
const A10_DELTA_ID: &str = "68b1ee66a652306537818d46674050017c389dea5e7ec06a78493c82f1d1f79d";

#[test]
fn a10_item_record() {
    let stored = hex(A10_ITEM.trim());
    let item = ItemRecord::decode(&stored).unwrap();
    assert_eq!(item.source_id, SourceId::from_bytes([0x22; 16]));
    assert_eq!(item.native_id, b"docs/hello.txt");
    assert_eq!(item.title, "hello.txt");
    assert_eq!(item.modified, Some(1_700_000_000_000));
    assert_eq!(item.created, None);
    assert_eq!(item.size, 5);
    assert_eq!(item.media_type.as_deref(), Some("text/plain"));
    // The metadata is the CBOR map {"mode": 420}.
    assert_eq!(item.metadata, Some(hex("a1646d6f64651901a4")));
    assert_eq!(item.content, [id(A10_CONTENT_ID)]);
    assert_eq!(item.encode().unwrap(), stored);
}

#[test]
fn a10_delta_entry() {
    let stored = hex(A10_DELTA.trim());
    let delta = DeltaEntry::decode(&stored).unwrap();
    assert_eq!(delta.source_id, SourceId::from_bytes([0x22; 16]));
    assert_eq!(delta.sequence, 1);
    assert_eq!(delta.parent, None);
    assert_eq!(delta.snapshot_id, SnapshotId::from_bytes([0x33; 16]));
    assert_eq!(delta.time, 1_700_000_001_000);
    assert_eq!(delta.connector_cursor, None);
    assert_eq!(delta.changed.len(), 1);
    let change = &delta.changed[0];
    assert_eq!(
        change.item_key,
        ItemKey::from_bytes(hex(A10_ITEM_KEY).try_into().unwrap())
    );
    assert_eq!(change.item_record, id(A10_ITEM_ID));
    assert_eq!(change.content, [id(A10_CONTENT_ID)]);
    assert!(delta.deleted.is_empty());
    assert_eq!(delta.encode().unwrap(), stored);
}

#[test]
fn a10_snapshot_header() {
    let stored = hex(A10_SNAPSHOT.trim());
    let header = SnapshotHeader::decode(&stored).unwrap();
    assert_eq!(header.source_id, SourceId::from_bytes([0x22; 16]));
    assert_eq!(header.snapshot_id, SnapshotId::from_bytes([0x33; 16]));
    assert_eq!(header.time, 1_700_000_001_000);
    assert_eq!(header.item_map_root, None);
    assert_eq!(header.parent_snapshot, None);
    assert_eq!(header.journal_entry, id(A10_DELTA_ID));
    assert_eq!(header.journal_sequence, 1);
    assert_eq!(header.statistics, Some(Statistics { items: 1, size: 5 }));
    // The copy of the essential fields is the one of the config of A.9.
    let file = hex(A9_FILE.trim());
    let config = StoreConfig::decode(split_config_file(&file).unwrap().0).unwrap();
    assert_eq!(header.store, config.essentials);
    assert_eq!(header.encode().unwrap(), stored);
}

#[test]
fn a13_snapshot_header_of_a_journal() {
    let stored = hex(A13_SNAPSHOT.trim());
    let header = SnapshotHeader::decode(&stored).unwrap();
    assert_eq!(header.journal_entry, id(A10_DELTA_ID));
    assert_eq!(header.statistics, Some(Statistics { items: 1, size: 5 }));
    // The copy of the essential fields is the one of the config of the journal.
    let file = hex(A13_FILE.trim());
    let config = StoreConfig::decode(split_config_file(&file).unwrap().0).unwrap();
    assert_eq!(header.store, config.essentials);
    assert_eq!(header.store.cipher_suite, CipherSuite::None);
    assert_eq!(header.encode().unwrap(), stored);
}

#[test]
fn a11_writer_lock() {
    let bytes = hex("a2015055555555555555555555555555555555021b0000018bcfe56fd0");
    let lock = LockFile::decode(&bytes).unwrap();
    assert_eq!(lock.holder_id, HolderId::from_bytes([0x55; 16]));
    assert_eq!(lock.heartbeat, 1_700_000_002_000);
    assert_eq!(lock.encode(), bytes);
}
