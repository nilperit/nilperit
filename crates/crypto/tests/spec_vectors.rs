//! Tests against the test vectors of format.md A.8 (a sealed pack), A.9 (keys and the config of a
//! vault) and A.10 (the snapshot header file). The vectors are the files in
//! `crates/fuzz/vectors`. They were made with other implementations (the Python `blake3`,
//! `mnemonic` and PyNaCl packages), not with this crate.

use std::convert::Infallible;

use nilperit_crypto::{
    AeadKey, CryptoRng, RootSeed, WriterKey, config_mac, decrypt, encrypt, verify_config_mac,
};
use x_wing::kem::common::rand_core::{TryCryptoRng, TryRng};

/// A "random" number generator that always gives the same byte. It lets a test
/// make the nonces of the vector. NOT secure: only for tests.
struct FixedRng(u8);

impl TryRng for FixedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_ne_bytes([self.0; 4]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_ne_bytes([self.0; 8]))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        dst.fill(self.0);
        Ok(())
    }
}
impl TryCryptoRng for FixedRng {}

fn _assert_crypto_rng<R: CryptoRng>(_: &R) {}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn bytes32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

fn range32(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start + i as u8)
}

// ---- A.9: keys and the vault config
const A9_WORDS: &str = "pass artist pottery enable foil fatigue pencil crystal produce grace hill garage arch sun solution note repeat saddle common install rookie gain wife theme";
const A9_WRITER: &str = "602b54db5ed2a3c74b36a568b852de6a126d2dec9b1971ea7c1f3ec4cf422c6c";
const A9_READ: &str = "e943a3cea78674c96b2354ec08caf3064ed001589a3919e75e59a4af2a333b77";
const A9_CONFIG_MAC_KEY: &str = "b6de912a5d95d54c54ac2487914b5ab0a3976e70ea126ac390eb1e5569ee953f";
const A9_SNAPSHOT_HEADER_KEY: &str =
    "6f5e6da437a1f6651279a3b50bddffada3bcfde1573ba1285b41cba6fd460f61";
const A9_CONDEMNATION_KEY: &str =
    "0a96deb444a02736cfd2c4a70e0586f1e8c11abad91b0b6ef5a193d1f3bb8777";
const A9_INDEX_SEGMENT_KEY: &str =
    "0e2db11232654989fd38827244a634d1ea545f11500c7453c63419997ae7b75f";
const A9_PACK_OBJECT_KEY: &str = "b51b12b1ff96580e7e9faf30f1eacfa111927612515cee94780e4d4fa8a81508";
const A9_PACK_TABLE_KEY: &str = "ddc557fb4f9ce07ae8c74f25b59982ccad494a32786ac3eb27b83fbfa59834c0";
// The config file of A.9.5 is the map and the MAC. The snapshot header file of A.10.5 is the
// nonce, the ciphertext and the tag of the snapshot header of A.10.4.
const A9_CONFIG_FILE: &str = include_str!("../../fuzz/vectors/a09_5_vault_config_file.hex");
const A10_SNAPSHOT_HEADER: &str =
    include_str!("../../fuzz/vectors/a10_4_snapshot_header_vault.hex");
const A10_SNAPSHOT_FILE: &str =
    include_str!("../../fuzz/vectors/a10_5_snapshot_header_file_vault.hex");

fn a9_root() -> RootSeed {
    RootSeed::from_bytes(range32(0xa0))
}

#[test]
fn a9_recovery_phrase() {
    assert_eq!(&*a9_root().to_phrase(), A9_WORDS);
    let back = RootSeed::from_phrase(A9_WORDS).unwrap();
    assert_eq!(back.as_bytes(), &range32(0xa0));
}

#[test]
fn a9_keys_from_the_root_seed() {
    let root = a9_root();
    assert_eq!(root.writer_key().as_bytes(), &bytes32(A9_WRITER));
    assert_eq!(root.read_key().as_bytes(), &bytes32(A9_READ));
}

#[test]
fn a9_keys_from_the_writer_key() {
    let writer = a9_root().writer_key();
    assert_eq!(
        writer.config_mac_key().as_bytes(),
        &bytes32(A9_CONFIG_MAC_KEY)
    );
    assert_eq!(
        writer.snapshot_header_key().as_bytes(),
        &bytes32(A9_SNAPSHOT_HEADER_KEY)
    );
    assert_eq!(
        writer.condemnation_record_key().as_bytes(),
        &bytes32(A9_CONDEMNATION_KEY)
    );
    assert_eq!(
        writer.index_segment_key().as_bytes(),
        &bytes32(A9_INDEX_SEGMENT_KEY)
    );
    assert_eq!(
        writer.pack_object_key().as_bytes(),
        &bytes32(A9_PACK_OBJECT_KEY)
    );
    assert_eq!(
        writer.pack_table_key().as_bytes(),
        &bytes32(A9_PACK_TABLE_KEY)
    );
}

#[test]
fn a10_snapshot_header_file() {
    // Nonce `04` x 24, then the encryption with the snapshot header key and empty data.
    let key = a9_root().writer_key().snapshot_header_key();
    let file = hex(A10_SNAPSHOT_FILE.trim());
    assert_eq!(file[..24], [4u8; 24]);
    assert_eq!(
        decrypt(&key, &[], &file).unwrap(),
        hex(A10_SNAPSHOT_HEADER.trim())
    );
    let again = encrypt(
        &key,
        &[],
        &hex(A10_SNAPSHOT_HEADER.trim()),
        &mut FixedRng(4),
    )
    .unwrap();
    assert_eq!(again, file);
}

#[test]
fn a9_config_mac() {
    let key = a9_root().writer_key().config_mac_key();
    let file = hex(A9_CONFIG_FILE.trim());
    let (map, mac) = file.split_at(file.len() - 32);
    let map = map.to_vec();
    let mac: [u8; 32] = mac.try_into().unwrap();
    assert_eq!(config_mac(&key, &map), mac);
    assert!(verify_config_mac(&key, &map, &mac));
    let mut bad = map.clone();
    bad[0] ^= 1;
    assert!(!verify_config_mac(&key, &bad, &mac));
}

// ---- A.8: a sealed pack (412 bytes)
const A8_PACK: &str = include_str!("../../fuzz/vectors/a08_5_sealed_pack.hex");
const A8_CHUNK_ID: &str = "eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc985631";
const A8_CONTENT_ID: &str = "844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1";
const A8_CHUNK_COMPRESSED: &str = "cb48cdc9c90700";
const A8_CONTENT_STORED: &str = "a30002010102a401815820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563102050358204a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac0401";
const A8_TABLE_PLAIN: &str = "a30003010102a10182875820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc985631016152183e182f676465666c61746505875820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1026157186d187a646e6f6e651852";
const A8_PACK_OBJECT_KEY: &str = "80f42359c8d9d1116b328bc1ff160b156b538c8a70d97e7a172ff6e85acab695";
const A8_PACK_TABLE_KEY: &str = "3e270c1ce6008461ef7d7d2e9e6227e2a957be88a725a489b01c102567eab5a2";

struct A8 {
    pack: Vec<u8>,
    pack_key: AeadKey,
    object_key: AeadKey,
    table_key: AeadKey,
}

fn a8() -> A8 {
    let writer = WriterKey::from_bytes(range32(0x20));
    // The keys of A.8.3 come from the writer key `20 21 ... 3f`.
    assert_eq!(
        writer.pack_object_key().as_bytes(),
        &bytes32(A8_PACK_OBJECT_KEY)
    );
    assert_eq!(
        writer.pack_table_key().as_bytes(),
        &bytes32(A8_PACK_TABLE_KEY)
    );
    A8 {
        pack: hex(A8_PACK.trim()),
        pack_key: AeadKey::from_bytes(range32(0x40)),
        object_key: writer.pack_object_key(),
        table_key: writer.pack_table_key(),
    }
}

fn object_aad(id: &str, type_id: u32) -> Vec<u8> {
    let mut aad = hex(id);
    aad.extend(type_id.to_le_bytes());
    aad
}

// Positions in the pack (format.md A.8.4).
const HEADER_END: usize = 62;
const CHUNK: (usize, usize) = (62, 109);
const CONTENT: (usize, usize) = (109, 231);
// The trailer is: seal size (4 bytes), the seal (4 bytes), the packed object table.
const TABLE: (usize, usize) = (231 + 8, 388);

#[test]
fn a8_decrypts_every_packed_object_of_the_vector() {
    let v = a8();
    // The R chunk: pack key, associated data is the object ID and the type ID 1.
    let chunk = decrypt(
        &v.pack_key,
        &object_aad(A8_CHUNK_ID, 1),
        &v.pack[CHUNK.0..CHUNK.1],
    )
    .unwrap();
    assert_eq!(chunk, hex(A8_CHUNK_COMPRESSED));
    // The W content object: pack object key, type ID 2.
    let content = decrypt(
        &v.object_key,
        &object_aad(A8_CONTENT_ID, 2),
        &v.pack[CONTENT.0..CONTENT.1],
    )
    .unwrap();
    assert_eq!(content, hex(A8_CONTENT_STORED));
    // The object table: pack table key, associated data is the hash of the header.
    let header_hash = blake3::hash(&v.pack[..HEADER_END]);
    let table = decrypt(
        &v.table_key,
        header_hash.as_bytes(),
        &v.pack[TABLE.0..TABLE.1],
    )
    .unwrap();
    assert_eq!(table, hex(A8_TABLE_PLAIN));
}

#[test]
fn a8_encrypts_to_exactly_the_bytes_of_the_vector() {
    let v = a8();
    // The vector uses the nonces `01..`, `02..` and `03..` (24 bytes each).
    let chunk = encrypt(
        &v.pack_key,
        &object_aad(A8_CHUNK_ID, 1),
        &hex(A8_CHUNK_COMPRESSED),
        &mut FixedRng(1),
    )
    .unwrap();
    assert_eq!(chunk, v.pack[CHUNK.0..CHUNK.1]);
    let content = encrypt(
        &v.object_key,
        &object_aad(A8_CONTENT_ID, 2),
        &hex(A8_CONTENT_STORED),
        &mut FixedRng(2),
    )
    .unwrap();
    assert_eq!(content, v.pack[CONTENT.0..CONTENT.1]);
    let header_hash = blake3::hash(&v.pack[..HEADER_END]);
    let table = encrypt(
        &v.table_key,
        header_hash.as_bytes(),
        &hex(A8_TABLE_PLAIN),
        &mut FixedRng(3),
    )
    .unwrap();
    assert_eq!(table, v.pack[TABLE.0..TABLE.1]);
}

#[test]
fn a8_a_packed_object_moved_to_another_entry_is_rejected() {
    let v = a8();
    // The associated data binds a packed object to its object ID and type ID.
    let moved = decrypt(
        &v.object_key,
        &object_aad(A8_CHUNK_ID, 2),
        &v.pack[CONTENT.0..CONTENT.1],
    );
    assert!(moved.is_err());
    let wrong_type = decrypt(
        &v.object_key,
        &object_aad(A8_CONTENT_ID, 1),
        &v.pack[CONTENT.0..CONTENT.1],
    );
    assert!(wrong_type.is_err());
    // A damaged header makes the object table fail.
    let mut header = v.pack[..HEADER_END].to_vec();
    header[20] ^= 1;
    let bad = decrypt(
        &v.table_key,
        blake3::hash(&header).as_bytes(),
        &v.pack[TABLE.0..TABLE.1],
    );
    assert!(bad.is_err());
}
