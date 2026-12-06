//! The inputs that the mutations start from: valid input of every kind.
//!
//! Most of them are made by the encoders of the format crate. The packs are the test vectors A.8
//! and A.12 of format.md (files in `vectors/`). Other software than this code made them.

use crate::checks::pack_file;
use crate::fixtures::unhex;
use nilperit_format::pack::CipherSuite;
use nilperit_format::{
    Change, ChunkingProfile, ContentHash, ContentObject, DeltaEntry, Envelope, HolderId, ItemKey,
    ItemRecord, LockFile, ObjectId, ObjectTable, SnapshotHeader, SnapshotId, SourceId, Statistics,
    VaultConfig, VaultEssentials, VaultId, join_config_file, plain_check_value,
};

/// The sealed pack of A.8 (412 bytes).
pub const A8_PACK: &str = include_str!("../vectors/a08_5_sealed_pack.hex");

/// The plaintext of its object table (109 bytes, A.8.3).
pub const A8_TABLE: &str = "a30003010102a10182875820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc985631016152183e182f676465666c61746505875820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1026157186d187a646e6f6e651852";

/// The pack with `none` of A.12 (280 bytes).
pub const NONE_PACK: &str = include_str!("../vectors/a12_4_pack_none.hex");

/// The plaintext of its object table (104 bytes, entries of 6 items).
pub const NONE_TABLE: &str = "a30003010102a10182865820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563101181f07676465666c61746505865820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed10218261852646e6f6e651852";

// The positions in the sealed pack.
const HEADER: (usize, usize) = (0, 62);
const BODY: (usize, usize) = (62, 231);
const TRAILER: (usize, usize) = (231, 388);
const FOOTER: (usize, usize) = (388, 412);
/// The seal of the sealed pack is a placeholder of 4 bytes.
const SEAL: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
// The positions in the pack with `none`.
const NONE_HEADER: (usize, usize) = (0, 31);
const NONE_BODY: (usize, usize) = (31, 120);
const NONE_TRAILER: (usize, usize) = (120, 256);
const NONE_FOOTER: (usize, usize) = (256, 280);

fn id(byte: u8) -> ObjectId {
    ObjectId::from_bytes([byte; 32])
}

/// The metadata of an item: `{"mode": 420}` (format.md A.10.2).
fn metadata() -> Vec<u8> {
    vec![0xa1, 0x64, b'm', b'o', b'd', b'e', 0x19, 0x01, 0xa4]
}

/// The essential fields of a vault (sealed, with a read public key).
fn essentials() -> VaultEssentials {
    VaultEssentials {
        format_version: 0,
        vault_id: VaultId::from_bytes([0x11; 16]),
        cipher_suite: CipherSuite::Sealed,
        hash: "blake3".into(),
        read_public_key: Some((0..32).collect()),
    }
}

/// The essential fields of a journal (`none`, no read public key).
fn plain_essentials() -> VaultEssentials {
    VaultEssentials {
        cipher_suite: CipherSuite::None,
        read_public_key: None,
        ..essentials()
    }
}

fn content_objects() -> Vec<Vec<u8>> {
    let one = ContentObject {
        chunks: vec![id(1), id(2), id(1)],
        size: 11,
        content_hash: ContentHash::from_bytes([3; 32]),
        chunking_profile: 1,
    };
    let empty = ContentObject {
        chunks: Vec::new(),
        size: 0,
        content_hash: ContentHash::from_bytes([4; 32]),
        chunking_profile: 2,
    };
    vec![one.encode().unwrap(), empty.encode().unwrap()]
}

fn item_records() -> Vec<Vec<u8>> {
    let full = ItemRecord {
        source_id: SourceId::from_bytes([0x22; 16]),
        native_id: b"docs/hello.txt".to_vec(),
        title: "hello.txt".into(),
        modified: Some(1_700_000_000_000),
        created: Some(-5),
        size: 5,
        media_type: Some("text/plain".into()),
        metadata: Some(metadata()),
        content: vec![id(5)],
    };
    let minimal = ItemRecord {
        source_id: SourceId::from_bytes([0x22; 16]),
        native_id: vec![0],
        title: String::new(),
        modified: None,
        created: None,
        size: 0,
        media_type: None,
        metadata: None,
        content: Vec::new(),
    };
    vec![full.encode().unwrap(), minimal.encode().unwrap()]
}

fn delta_entries() -> Vec<Vec<u8>> {
    let change = |byte: u8| Change {
        item_key: ItemKey::from_bytes([byte; 32]),
        item_record: id(byte),
        content: vec![id(byte + 100)],
    };
    let first = DeltaEntry {
        source_id: SourceId::from_bytes([0x22; 16]),
        sequence: 1,
        parent: None,
        snapshot_id: SnapshotId::from_bytes([0x33; 16]),
        time: 1_700_000_001_000,
        connector_cursor: None,
        changed: vec![change(1), change(2)],
        deleted: Vec::new(),
    };
    let second = DeltaEntry {
        sequence: 2,
        parent: Some(id(9)),
        connector_cursor: Some(vec![1, 2, 3]),
        changed: vec![change(3)],
        deleted: vec![ItemKey::from_bytes([1; 32]), ItemKey::from_bytes([5; 32])],
        ..first.clone()
    };
    vec![first.encode().unwrap(), second.encode().unwrap()]
}

fn snapshot_headers() -> Vec<Vec<u8>> {
    let first = SnapshotHeader {
        source_id: SourceId::from_bytes([0x22; 16]),
        snapshot_id: SnapshotId::from_bytes([0x33; 16]),
        time: 1_700_000_001_000,
        item_map_root: None,
        parent_snapshot: None,
        journal_entry: id(7),
        journal_sequence: 1,
        statistics: None,
        vault: essentials(),
    };
    let second = SnapshotHeader {
        item_map_root: Some(id(8)),
        parent_snapshot: Some(SnapshotId::from_bytes([0x44; 16])),
        journal_sequence: 2,
        statistics: Some(Statistics {
            items: 3,
            size: 4096,
        }),
        ..first.clone()
    };
    let journal = SnapshotHeader {
        vault: plain_essentials(),
        ..first.clone()
    };
    vec![
        first.encode().unwrap(),
        second.encode().unwrap(),
        journal.encode().unwrap(),
    ]
}

fn vault_configs() -> Vec<Vec<u8>> {
    let config = VaultConfig {
        essentials: essentials(),
        sequence: 1,
        chunking_profiles: vec![
            ChunkingProfile {
                id: 1,
                algorithm: "fixed".into(),
                min_size: 0,
                avg_size: 0,
                max_size: 262_144,
            },
            ChunkingProfile {
                id: 2,
                algorithm: "fixed".into(),
                min_size: 0,
                avg_size: 0,
                max_size: 2_097_152,
            },
        ],
    };
    let map = config.encode().unwrap();
    let file = join_config_file(&map, &[0x5a; 32]).unwrap();
    // The config of a journal: no read public key, and a check value at the end.
    let plain = VaultConfig {
        essentials: plain_essentials(),
        ..config
    };
    let plain_map = plain.encode().unwrap();
    let plain_file = join_config_file(&plain_map, &plain_check_value(&plain_map)).unwrap();
    vec![map, file, plain_map, plain_file]
}

fn lock_files() -> Vec<Vec<u8>> {
    let lock = LockFile {
        holder_id: HolderId::from_bytes([0x55; 16]),
        heartbeat: 1_700_000_002_000,
    };
    vec![lock.encode()]
}

fn object_tables() -> Vec<Vec<u8>> {
    let sealed = ObjectTable::decode(&unhex(A8_TABLE), CipherSuite::Sealed)
        .expect("the table of the sealed pack");
    let plain = ObjectTable::decode(&unhex(NONE_TABLE), CipherSuite::None)
        .expect("the table of the pack with none");
    vec![
        unhex(A8_TABLE),
        unhex(NONE_TABLE),
        sealed.encode(CipherSuite::Sealed).unwrap(),
        plain.encode(CipherSuite::None).unwrap(),
        ObjectTable::default().encode(CipherSuite::Sealed).unwrap(),
        ObjectTable::default().encode(CipherSuite::None).unwrap(),
    ]
}

fn envelopes() -> Vec<Vec<u8>> {
    vec![
        Envelope::encode(5, 1, &[0xa0]).unwrap(),
        // The body of A.1: `{1: 7, 2: "ab"}`.
        Envelope::encode(5, 1, &[0xa2, 0x01, 0x07, 0x02, 0x62, 0x61, 0x62]).unwrap(),
    ]
}

/// Small CBOR items of every kind, and some that the strict check refuses.
fn cbor() -> Vec<Vec<u8>> {
    vec![
        vec![0x00],
        vec![0x17],
        vec![0x18, 0x18],
        vec![0x19, 0x01, 0x00],
        vec![0x1b, 0, 0, 0, 1, 0, 0, 0, 0],
        vec![0x20],
        vec![0x40],
        vec![0x43, 1, 2, 3],
        vec![0x60],
        vec![0x62, b'a', b'b'],
        vec![0x80],
        vec![0x82, 0x01, 0x02],
        vec![0xa0],
        vec![0xa2, 0x01, 0x02, 0x03, 0x04],
        vec![0xa1, 0x61, b'a', 0x81, 0xa0],
        // Not accepted: not the shortest form, not sorted, indefinite, a tag, a float.
        vec![0x18, 0x01],
        vec![0xa2, 0x03, 0x00, 0x01, 0x00],
        vec![0x9f, 0x01, 0xff],
        vec![0xc0, 0x00],
        vec![0xf9, 0x3c, 0x00],
    ]
}

fn a8(range: (usize, usize)) -> Vec<u8> {
    unhex(A8_PACK)[range.0..range.1].to_vec()
}

fn none(range: (usize, usize)) -> Vec<u8> {
    unhex(NONE_PACK)[range.0..range.1].to_vec()
}

fn pack_parts() -> Vec<Vec<u8>> {
    vec![
        a8(HEADER),
        a8(TRAILER),
        a8(FOOTER),
        unhex(A8_PACK),
        none(NONE_HEADER),
        none(NONE_TRAILER),
        none(NONE_FOOTER),
        unhex(NONE_PACK),
        vec![0; 24],
        vec![0; 12],
    ]
}

/// The input of `pack_with_table`: the cipher suite (0 is sealed, 1 is `none`), the size of the
/// body (2 bytes), the body, the size of the seal (1 byte), the seal, and the plaintext of the
/// object table.
fn table_input(suite: u8, body: &[u8], seal: &[u8], table: &[u8]) -> Vec<u8> {
    let mut input = vec![suite];
    input.extend_from_slice(&(body.len() as u16).to_le_bytes());
    input.extend_from_slice(body);
    input.push(seal.len() as u8);
    input.extend_from_slice(seal);
    input.extend_from_slice(table);
    input
}

fn packs_with_table() -> Vec<Vec<u8>> {
    let table = unhex(A8_TABLE);
    let plain = unhex(NONE_TABLE);
    vec![
        table_input(0, &a8(BODY), &SEAL, &table),
        table_input(
            0,
            &[],
            &[],
            &ObjectTable::default().encode(CipherSuite::Sealed).unwrap(),
        ),
        table_input(0, &a8(BODY), &[], &table),
        table_input(1, &none(NONE_BODY), &[], &plain),
        table_input(
            1,
            &[],
            &[],
            &ObjectTable::default().encode(CipherSuite::None).unwrap(),
        ),
    ]
}

/// The input of `pack_with_object`: the compression, the unpacked size (2 bytes), and the
/// bytes of the packed object.
fn object_input(deflate: bool, unpacked: u16, packed: &[u8]) -> Vec<u8> {
    let mut input = vec![u8::from(deflate)];
    input.extend_from_slice(&unpacked.to_le_bytes());
    input.extend_from_slice(packed);
    input
}

fn packs_with_object() -> Vec<Vec<u8>> {
    // `hello` as one DEFLATE stream (format.md A.7.1), the same bytes not compressed, and a
    // stream that makes 1000 bytes from a few.
    let repeated = b"nilperit ".repeat(111);
    let stream = miniz_oxide::deflate::compress_to_vec(&repeated, 6);
    vec![
        object_input(true, 5, &unhex("cb48cdc9c90700")),
        object_input(false, 5, b"hello"),
        object_input(true, repeated.len() as u16, &stream),
        object_input(true, 0, &[0x03, 0x00]),
    ]
}

fn encryptions() -> Vec<Vec<u8>> {
    vec![
        vec![0; 1192],
        vec![0; 40],
        vec![0; 1216],
        a8((62, 109)),
        Vec::new(),
    ]
}

/// The input of `chunker`: the size of a chunk, the sizes of eight pieces, and the bytes.
fn chunkers() -> Vec<Vec<u8>> {
    let mut one = vec![2, 1, 2, 3, 4, 5, 6, 7, 8];
    one.extend_from_slice(b"abcdefghijklmnopqrstuvwxyz");
    let mut two = vec![63, 255, 255, 255, 255, 255, 255, 255, 255];
    two.extend((0..200u8).collect::<Vec<_>>());
    vec![one, two, vec![0], vec![5, 1, 1, 1, 1, 1, 1, 1, 1]]
}

/// The seeds of a check, by its name (see `checks::TARGETS`). Every seed is valid input, or
/// input that the check refuses in a way that the mutations can turn into valid input.
pub fn seeds(target: &str) -> Vec<Vec<u8>> {
    match target {
        "canonical" => {
            let mut all = cbor();
            all.extend(content_objects());
            all.extend(item_records());
            all.extend(delta_entries());
            all.extend(snapshot_headers());
            all.extend(vault_configs().into_iter().take(1));
            all.extend(lock_files());
            all.extend(envelopes());
            all
        }
        "envelope" => {
            let mut all = envelopes();
            all.extend(content_objects());
            all.extend(item_records());
            all
        }
        "content_object" => content_objects(),
        "item_record" => item_records(),
        "delta_entry" => delta_entries(),
        "snapshot_header" => snapshot_headers(),
        "vault_config" => vault_configs(),
        "lock_file" => lock_files(),
        "object_table" => object_tables(),
        "pack_parts" => pack_parts(),
        "pack_with_table" => packs_with_table(),
        "pack_with_object" => packs_with_object(),
        "encryption" => encryptions(),
        "chunker" => chunkers(),
        other => panic!("no check with the name {other}"),
    }
}

/// The sealed pack that `pack_with_table` makes from its seed. It is the sealed pack above.
pub fn a8_pack_from_seed() -> Vec<u8> {
    pack_file(CipherSuite::Sealed, &a8(BODY), &SEAL, &unhex(A8_TABLE))
}

/// The pack with `none` that `pack_with_table` makes from its seed.
pub fn none_pack_from_seed() -> Vec<u8> {
    pack_file(CipherSuite::None, &none(NONE_BODY), &[], &unhex(NONE_TABLE))
}
