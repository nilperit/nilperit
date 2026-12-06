//! Opening a pack (format.md 6.7.5, steps 1 to 4).
//!
//! `Pack::open` reads the parts of a pack that tell what is in it: the footer,
//! the header, and the trailer. A sealed pack needs the writer key, so a vault can use
//! it too. A pack with the cipher suite `none` needs no key. It does not read the objects,
//! and it does not open the seal. A pack with a damaged seal still gives its W objects.
//!
//! It does not check the name of the pack against the hash of the file, because
//! that needs a read of the whole file. The tags check every part that a reader
//! uses. A scrub checks the names (format.md 9.2, 10.1).

use crate::layout::pack_path;
use crate::target::{Target, TargetError};
use alloc::vec::Vec;
use core::fmt;
use nilperit_format::pack::FOOTER_SIZE;
use nilperit_format::pack::{CipherSuite, check_value};
use nilperit_format::{
    Compression, Footer, Header, KeyClass, ObjectId, ObjectTable, ObjectTableEntry, PackError,
    PackName, Trailer,
};
use nilperit_format::{Keyring, KeyringError};

/// A pack could not be opened.
#[derive(Debug)]
pub enum PackOpenError {
    /// The target failed. A pack that is not there is `Target(NotFound)`.
    Target(TargetError),
    /// The pack breaks a rule of the format.
    Format(PackError),
    /// The tag of the object table is not correct: the pack is damaged, or it
    /// belongs to another vault.
    NotAuthentic,
    /// The check value of a pack with `none` is not correct: the pack is damaged.
    BadCheckValue,
    /// The pack is sealed, and the caller gave no writer key.
    NeedsWriterKey,
}

impl fmt::Display for PackOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Target(e) => e.fmt(f),
            Self::Format(e) => e.fmt(f),
            Self::NotAuthentic => f.write_str("the object table of the pack is not authentic"),
            Self::BadCheckValue => f.write_str("the check value of the pack is not correct"),
            Self::NeedsWriterKey => f.write_str("the pack is sealed and needs the writer key"),
        }
    }
}

impl core::error::Error for PackOpenError {}

impl From<TargetError> for PackOpenError {
    fn from(e: TargetError) -> Self {
        Self::Target(e)
    }
}

impl From<PackError> for PackOpenError {
    fn from(e: PackError) -> Self {
        Self::Format(e)
    }
}

/// The associated data of a packed object: the object ID and the type ID as 4
/// bytes, little-endian (format.md 6.7.2.3).
fn associated_data(entry: &ObjectTableEntry) -> [u8; 36] {
    let mut aad = [0u8; 36];
    aad[..32].copy_from_slice(entry.object_id.as_bytes());
    aad[32..].copy_from_slice(&entry.object_type.to_le_bytes());
    aad
}

/// An object could not be read from a pack.
#[derive(Debug)]
pub enum ObjectReadError {
    /// The target failed.
    Target(TargetError),
    /// The object table of the pack has no entry with this object ID.
    NotInPack,
    /// The entry has another type than the caller expects.
    WrongType,
    /// The pack key of an R object cannot be opened because the pack uses an
    /// algorithm that this code does not know.
    UnknownAlgorithm,
    /// The seal does not open with the read key.
    Seal,
    /// The object is an R object, and the reader has no read key. A node never
    /// has it (ADR 0004).
    NoReadKey,
    /// The tag of the object is not correct: the object is damaged, or it does
    /// not belong to its entry (format.md 6.7.2.3).
    NotAuthentic,
    /// The DEFLATE stream is not valid, or it is longer than the unpacked size.
    BadCompression,
    /// The unpacked bytes do not have the unpacked size of the table.
    SizeMismatch,
    /// The unpacked bytes do not have the object ID of their entry.
    IdMismatch,
    /// The object does not fit in the memory of this reader (format.md 6.7.6.3).
    TooLarge,
}

impl fmt::Display for ObjectReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Target(e) => e.fmt(f),
            Self::NotInPack => f.write_str("the object is not in the pack"),
            Self::WrongType => f.write_str("the object has another type than expected"),
            Self::UnknownAlgorithm => f.write_str("the pack uses an unknown algorithm"),
            Self::Seal => f.write_str("the seal does not open"),
            Self::NoReadKey => f.write_str("the object needs the read key, which is not here"),
            Self::NotAuthentic => f.write_str("the object is not authentic"),
            Self::BadCompression => f.write_str("the compressed bytes are not valid"),
            Self::SizeMismatch => f.write_str("the object does not have its unpacked size"),
            Self::IdMismatch => f.write_str("the object does not have its object ID"),
            Self::TooLarge => f.write_str("the object is too large for this reader"),
        }
    }
}

impl core::error::Error for ObjectReadError {}

impl From<TargetError> for ObjectReadError {
    fn from(e: TargetError) -> Self {
        Self::Target(e)
    }
}

/// A pack that has been opened: its header, its sealed pack key, and its object
/// table. The objects are not read yet.
#[derive(Debug)]
pub struct Pack {
    name: PackName,
    header: Header,
    header_len: usize,
    header_hash: [u8; 32],
    seal: Vec<u8>,
    table: ObjectTable,
}

impl Pack {
    /// Opens the pack with this name.
    ///
    /// A sealed pack needs the keys (`keys` is `None` for a pack with `none`, which has
    /// nothing to open). A sealed pack and no keys is `NeedsWriterKey`.
    pub async fn open<T: Target>(
        target: &T,
        name: PackName,
        keys: Option<&dyn Keyring>,
    ) -> Result<Self, PackOpenError> {
        let path = pack_path(&name);
        let file_size = target.len(&path).await?;

        // 1. The footer. A pack that is shorter than a footer has none.
        let footer_start = file_size
            .checked_sub(FOOTER_SIZE as u64)
            .ok_or(PackError::Truncated)?;
        let footer_bytes: [u8; FOOTER_SIZE] = target
            .read_range(&path, footer_start..file_size)
            .await?
            .try_into()
            .map_err(|_| PackError::Truncated)?;
        let footer = Footer::decode(&footer_bytes)?;

        // 3. The header: first its length, then the whole header. This comes
        // before the trailer, so a footer that lies cannot make us read far.
        let prefix = target.read_range(&path, 0..12.min(file_size)).await?;
        let header_len = Header::len_from_prefix(&prefix)?;
        let header_bytes = target.read_range(&path, 0..header_len as u64).await?;
        let header = Header::decode(&header_bytes)?;
        footer.check(file_size, &header, header_len)?;

        // 2. The trailer. The checks above make the range lie inside the file.
        let trailer_end = footer.trailer_offset + u64::from(footer.trailer_size);
        let trailer_bytes = target
            .read_range(&path, footer.trailer_offset..trailer_end)
            .await?;
        let suite = header.cipher_suite;
        let trailer = Trailer::decode(&trailer_bytes, suite)?;

        // 4. The object table. In a sealed pack its tag authenticates the header as well. In a
        // pack with `none` the check value covers the header and the table.
        let header_hash = *blake3::hash(&header_bytes).as_bytes();
        let plain = match suite {
            CipherSuite::Sealed => {
                let keys = keys.ok_or(PackOpenError::NeedsWriterKey)?;
                keys.open_table(&header_hash, trailer.table)
                    .map_err(|_| PackOpenError::NotAuthentic)?
            }
            CipherSuite::None => {
                if trailer.check != check_value(&header_bytes, trailer.table) {
                    return Err(PackOpenError::BadCheckValue);
                }
                trailer.table.to_vec()
            }
        };
        let table = ObjectTable::decode(&plain, suite)?;
        table.validate(header_len, footer.trailer_offset, trailer.seal.len(), suite)?;

        Ok(Self {
            name,
            header,
            header_len,
            header_hash,
            seal: trailer.seal.to_vec(),
            table,
        })
    }

    /// Reads one object and returns its stored bytes (format.md 6.7.5, step 5).
    ///
    /// The caller says the type that it expects. An entry with another type gives
    /// `WrongType` before any byte is read: a chunk ID must not give the bytes of
    /// another kind of object.
    ///
    /// It checks the tag, decompresses to exactly the unpacked size, and checks the
    /// object ID. It returns no byte before all of these checks pass.
    pub async fn read_object<T: Target>(
        &self,
        target: &T,
        id: &ObjectId,
        object_type: u32,
        keys: &dyn Keyring,
    ) -> Result<Vec<u8>, ObjectReadError> {
        let entry = self
            .table
            .entries
            .iter()
            .find(|entry| entry.object_id == *id)
            .ok_or(ObjectReadError::NotInPack)?;
        if entry.object_type != object_type {
            return Err(ObjectReadError::WrongType);
        }
        // Check the size first, so that a reader with little memory stops early.
        let unpacked_size =
            usize::try_from(entry.unpacked_size).map_err(|_| ObjectReadError::TooLarge)?;

        // The table was checked in `open`, so the range lies inside the body.
        let end = entry.offset + u64::from(entry.packed_size);
        let packed = target
            .read_range(&pack_path(&self.name), entry.offset..end)
            .await?;

        // The most that the reader holds at one time is two copies of an object of the
        // limit (format.md 6.7.6): the packed bytes and the decrypted bytes, and then
        // the decrypted bytes and the unpacked bytes. So the packed bytes go as soon as they
        // are decrypted.
        let compressed = match entry.key_class {
            Some(class) => {
                let aad = associated_data(entry);
                let decrypted = match class {
                    KeyClass::W => keys.open_w_object(&aad, &packed),
                    KeyClass::R => {
                        if self.header.cipher_suite != CipherSuite::Sealed {
                            return Err(ObjectReadError::UnknownAlgorithm);
                        }
                        keys.open_r_object(&self.seal, &self.header_hash, &aad, &packed)
                    }
                }
                .map_err(|e| match e {
                    KeyringError::NotAuthentic => ObjectReadError::NotAuthentic,
                    KeyringError::NoReadKey => ObjectReadError::NoReadKey,
                    KeyringError::Seal => ObjectReadError::Seal,
                })?;
                drop(packed);
                decrypted
            }
            // A pack with `none`: the packed bytes are the compressed bytes. The object ID,
            // checked below, finds damage.
            None => packed,
        };

        let stored = match entry.compression {
            Compression::None => compressed,
            Compression::Deflate => {
                miniz_oxide::inflate::decompress_to_vec_with_limit(&compressed, unpacked_size)
                    .map_err(|_| ObjectReadError::BadCompression)?
            }
        };
        if stored.len() != unpacked_size {
            return Err(ObjectReadError::SizeMismatch);
        }
        let expected = nilperit_format::hash::object_id(entry.object_type, &stored);
        if expected != *entry.object_id.as_bytes() {
            return Err(ObjectReadError::IdMismatch);
        }
        Ok(stored)
    }

    /// The name of the pack.
    pub fn name(&self) -> &PackName {
        &self.name
    }

    /// The header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The length of the header in bytes. The first packed object starts here.
    pub fn header_len(&self) -> usize {
        self.header_len
    }

    /// The BLAKE3 hash of the header. It is the associated data of the seal.
    pub fn header_hash(&self) -> &[u8; 32] {
        &self.header_hash
    }

    /// The sealed pack key. It is empty when the pack has no R objects.
    pub fn seal(&self) -> &[u8] {
        &self.seal
    }

    /// The object table.
    pub fn table(&self) -> &ObjectTable {
        &self.table
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::pack_path;
    use crate::memory_target::MemoryTarget;
    use crate::test_util::block_on;
    use alloc::string::ToString;
    use alloc::vec;
    use nilperit_crypto::WriterKey;
    use nilperit_format::{Compression, KeyClass, PackClass};

    // The sealed pack of format.md A.8 (412 bytes), made with other software. Its writer key is
    // the 32 bytes `20 21 ... 3f` (A.8.2). The seal in the vector is a placeholder.
    const PACK_HEX: &str = include_str!("../../fuzz/vectors/a08_5_sealed_pack.hex");
    // The pack with `none` of format.md A.12 (280 bytes).
    const PACK_NONE_HEX: &str = include_str!("../../fuzz/vectors/a12_4_pack_none.hex");
    // The name of the pack.
    const PACK_NAME: &str = "3dbf401f49e2165df8cd99893459ede15da24f0861272bcf92044f34d4353ecf";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn writer() -> WriterKey {
        WriterKey::from_bytes(core::array::from_fn(|i| 0x20 + i as u8))
    }

    fn name() -> PackName {
        PackName::from_bytes(unhex(PACK_NAME).try_into().unwrap())
    }

    fn target_with(bytes: Vec<u8>) -> MemoryTarget {
        let target = MemoryTarget::new();
        target.insert(&pack_path(&name()), bytes);
        target
    }

    /// Keys with this writer key and nothing else that the vector needs.
    fn with_writer(writer: WriterKey) -> nilperit_crypto::Keys {
        nilperit_crypto::Keys::for_node(
            writer,
            nilperit_crypto::ReadKey::from_seed([9; 32]).public_key(),
        )
    }

    fn open(bytes: Vec<u8>) -> Result<Pack, PackOpenError> {
        block_on(Pack::open(&target_with(bytes), name(), Some(&a8_keys())))
    }

    #[test]
    fn opens_the_appendix_vector() {
        let pack = open(unhex(PACK_HEX.trim())).unwrap();
        assert_eq!(pack.name(), &name());
        assert_eq!(pack.header().class, PackClass::Data);
        assert_eq!(pack.header_len(), 62);
        assert_eq!(pack.seal(), [0xde, 0xad, 0xbe, 0xef]);
        let entries = &pack.table().entries;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].object_type, 1);
        assert_eq!(entries[0].key_class, Some(KeyClass::R));
        assert_eq!(entries[0].compression, Compression::Deflate);
        assert_eq!((entries[0].offset, entries[0].packed_size), (62, 47));
        assert_eq!(entries[1].object_type, 2);
        assert_eq!(entries[1].key_class, Some(KeyClass::W));
        assert_eq!(entries[1].compression, Compression::None);
        assert_eq!((entries[1].offset, entries[1].packed_size), (109, 122));
        let expected = "a179e2c1bd1f31aa259692970b22371e731d0f9ae635a1fb37d10ff546235321";
        assert_eq!(pack.header_hash()[..], unhex(expected)[..]);
    }

    #[test]
    fn a_missing_pack_is_not_found() {
        let result = block_on(Pack::open(&MemoryTarget::new(), name(), Some(&a8_keys())));
        assert!(matches!(
            result,
            Err(PackOpenError::Target(TargetError::NotFound))
        ));
    }

    #[test]
    fn rejects_a_pack_that_another_writer_key_opens() {
        let other = WriterKey::from_bytes([1; 32]);
        let result = block_on(Pack::open(
            &target_with(unhex(PACK_HEX.trim())),
            name(),
            Some(&with_writer(other)),
        ));
        assert!(matches!(result, Err(PackOpenError::NotAuthentic)));
    }

    #[test]
    fn rejects_a_pack_that_is_too_short() {
        for len in [0, 11, 23, 24, 62, 100, 387, 411] {
            let mut bytes = unhex(PACK_HEX.trim());
            bytes.truncate(len);
            assert!(open(bytes).is_err(), "length {len}");
        }
    }

    #[test]
    fn rejects_a_changed_byte_in_every_part_that_open_reads() {
        // The header (0..62), the trailer (231..388) and the footer (388..412).
        // The body (62..231) is not read here: the tags of the objects check it.
        // The seal (235..239) is not opened here either (see the next test).
        let good = unhex(PACK_HEX.trim());
        for position in (0..62).chain(231..235).chain(239..412) {
            let mut bytes = good.clone();
            bytes[position] ^= 1;
            assert!(open(bytes).is_err(), "byte {position}");
        }
    }

    #[test]
    fn does_not_open_the_seal() {
        // A damaged seal must not stop a reader from reading the W objects.
        let mut bytes = unhex(PACK_HEX.trim());
        bytes[235] ^= 1;
        let pack = open(bytes).unwrap();
        assert_eq!(pack.seal(), [0xdf, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn does_not_read_the_body() {
        let good = unhex(PACK_HEX.trim());
        let mut bytes = good.clone();
        bytes[100] ^= 1;
        assert!(open(bytes).is_ok());
    }

    #[test]
    fn rejects_a_footer_that_points_outside_the_file() {
        let mut bytes = unhex(PACK_HEX.trim());
        // The trailer offset (the first 8 bytes of the footer) goes beyond the file.
        bytes[388..396].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(open(bytes), Err(PackOpenError::Format(_))));
    }

    #[test]
    fn a_failing_target_is_an_error() {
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
                Ok(vec![])
            }
        }
        let result = block_on(Pack::open(&Failing, name(), Some(&a8_keys())));
        assert!(matches!(
            result,
            Err(PackOpenError::Target(TargetError::Other(_)))
        ));
    }

    // ---- Reading objects

    use crate::test_util::{TestKeys, TestObject, build_pack};
    use nilperit_crypto::{Keys, ReadKey};
    use nilperit_format::ObjectId;

    // The object ID of the content object in A.8.3, and its 82 stored bytes.
    const A8_CONTENT_ID: &str = "844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1";
    const A8_CONTENT: &str = "a30002010102a401815820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563102050358204a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac0401";
    const A8_CHUNK_ID: &str = "eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc985631";

    // The keys of A.8: the writer key `20 .. 3f`. The read key
    // is not part of the vector: its seal is a placeholder.
    fn a8_keys() -> Keys {
        Keys::new(writer(), ReadKey::from_seed([9; 32]))
    }

    fn oid(hex: &str) -> ObjectId {
        ObjectId::from_bytes(unhex(hex).try_into().unwrap())
    }

    fn read(
        pack: &Pack,
        target: &MemoryTarget,
        id: &ObjectId,
        keys: &dyn Keyring,
    ) -> Result<Vec<u8>, ObjectReadError> {
        // The tests ask for the type that the table gives, except for an object
        // that is not in the table.
        let object_type = pack
            .table()
            .entries
            .iter()
            .find(|entry| entry.object_id == *id)
            .map_or(0, |entry| entry.object_type);
        block_on(pack.read_object(target, id, object_type, keys))
    }

    #[test]
    fn reads_the_w_object_of_the_appendix_vector() {
        let target = target_with(unhex(PACK_HEX.trim()));
        let pack = block_on(Pack::open(&target, name(), Some(&a8_keys()))).unwrap();
        let stored = read(&pack, &target, &oid(A8_CONTENT_ID), &a8_keys()).unwrap();
        assert_eq!(stored, unhex(A8_CONTENT));
    }

    #[test]
    fn the_appendix_vector_has_no_seal_that_opens() {
        // The chunk is an R object, and the seal of the vector is a placeholder.
        let target = target_with(unhex(PACK_HEX.trim()));
        let pack = block_on(Pack::open(&target, name(), Some(&a8_keys()))).unwrap();
        let result = read(&pack, &target, &oid(A8_CHUNK_ID), &a8_keys());
        assert!(matches!(result, Err(ObjectReadError::Seal)));
    }

    #[test]
    fn rejects_an_object_of_another_type_than_expected() {
        let target = target_with(unhex(PACK_HEX.trim()));
        let pack = block_on(Pack::open(&target, name(), Some(&a8_keys()))).unwrap();
        // The content object has type 2.
        let result = block_on(pack.read_object(&target, &oid(A8_CONTENT_ID), 1, &a8_keys()));
        assert!(matches!(result, Err(ObjectReadError::WrongType)));
    }

    #[test]
    fn a_missing_object_is_not_in_the_pack() {
        let target = target_with(unhex(PACK_HEX.trim()));
        let pack = block_on(Pack::open(&target, name(), Some(&a8_keys()))).unwrap();
        let result = read(&pack, &target, &ObjectId::from_bytes([0; 32]), &a8_keys());
        assert!(matches!(result, Err(ObjectReadError::NotInPack)));
    }

    #[test]
    fn rejects_a_damaged_object_of_the_appendix_vector() {
        let mut bytes = unhex(PACK_HEX.trim());
        // The content object is at 109..231. Change one byte of its ciphertext.
        bytes[150] ^= 1;
        let target = target_with(bytes);
        let pack = block_on(Pack::open(&target, name(), Some(&a8_keys()))).unwrap();
        let result = read(&pack, &target, &oid(A8_CONTENT_ID), &a8_keys());
        assert!(matches!(result, Err(ObjectReadError::NotAuthentic)));
    }

    /// Opens a pack that the test builder made.
    fn built(objects: &[TestObject]) -> (Pack, MemoryTarget, TestKeys, Vec<ObjectId>) {
        let keys = TestKeys::new(0x50);
        let (bytes, ids) = build_pack(&keys, objects);
        let name = PackName::from_bytes(*blake3::hash(&bytes).as_bytes());
        let target = MemoryTarget::new();
        target.insert(&pack_path(&name), bytes);
        let pack = block_on(Pack::open(&target, name, Some(&keys.keys()))).unwrap();
        (pack, target, keys, ids)
    }

    fn repetitive() -> Vec<u8> {
        b"nilperit ".repeat(2000)
    }

    #[test]
    fn reads_every_combination_of_key_class_and_compression() {
        let objects = [
            TestObject::new(1, KeyClass::R, Compression::None, b"hello"),
            TestObject::new(1, KeyClass::R, Compression::Deflate, &repetitive()),
            TestObject::new(2, KeyClass::W, Compression::None, b"content object"),
            TestObject::new(2, KeyClass::W, Compression::Deflate, &repetitive()),
            TestObject::new(1, KeyClass::R, Compression::None, b""),
            TestObject::new(3, KeyClass::W, Compression::Deflate, b""),
        ];
        let (pack, target, keys, ids) = built(&objects);
        let reader_keys = keys.keys();
        for (object, id) in objects.iter().zip(&ids) {
            let stored = read(&pack, &target, id, &reader_keys).unwrap();
            assert_eq!(stored, object.stored);
        }
    }

    #[test]
    fn a_reader_with_the_wrong_read_key_cannot_open_an_r_object() {
        let objects = [TestObject::new(
            1,
            KeyClass::R,
            Compression::None,
            b"secret",
        )];
        let (pack, target, keys, ids) = built(&objects);
        let wrong = Keys::new(
            WriterKey::from_bytes(*keys.writer.as_bytes()),
            ReadKey::from_seed([0xee; 32]),
        );
        let result = read(&pack, &target, &ids[0], &wrong);
        assert!(matches!(result, Err(ObjectReadError::Seal)));
    }

    #[test]
    fn rejects_an_object_that_does_not_have_its_object_id() {
        let mut object = TestObject::new(1, KeyClass::W, Compression::None, b"data");
        // The tag is right for the claimed ID, but the bytes do not hash to it.
        let claimed = ObjectId::from_bytes([0x77; 32]);
        object.claim_id = Some(claimed);
        let (pack, target, keys, _) = built(&[object]);
        let result = read(&pack, &target, &claimed, &keys.keys());
        assert!(matches!(result, Err(ObjectReadError::IdMismatch)));
    }

    #[test]
    fn rejects_the_wrong_unpacked_size() {
        for (compression, size) in [
            (Compression::None, 3),
            (Compression::None, 12),
            (Compression::Deflate, 3),
            (Compression::Deflate, 12),
        ] {
            let mut object = TestObject::new(1, KeyClass::W, Compression::None, b"data data");
            object.compression = compression;
            object.claim_unpacked_size = Some(size);
            let (pack, target, keys, ids) = built(&[object]);
            let result = read(&pack, &target, &ids[0], &keys.keys());
            assert!(
                matches!(
                    result,
                    Err(ObjectReadError::SizeMismatch | ObjectReadError::BadCompression)
                ),
                "{compression:?} {size}"
            );
        }
    }

    #[test]
    fn rejects_a_pack_that_claims_an_object_above_the_limit() {
        use nilperit_format::{MAX_OBJECT_SIZE, PackError};
        // The claim is 4 GiB. A reader that believed it would allocate that much for the
        // output of a few bytes of DEFLATE.
        for size in [MAX_OBJECT_SIZE + 1, u32::MAX] {
            let mut object = TestObject::new(1, KeyClass::W, Compression::Deflate, &[0u8; 100]);
            object.claim_unpacked_size = Some(size);
            let keys = TestKeys::new(0x50);
            let (bytes, _) = build_pack(&keys, &[object]);
            let name = PackName::from_bytes(*blake3::hash(&bytes).as_bytes());
            let target = MemoryTarget::new();
            target.insert(&pack_path(&name), bytes);
            let opened = block_on(Pack::open(&target, name, Some(&keys.keys())));
            assert!(
                matches!(opened, Err(PackOpenError::Format(PackError::TooLarge(_)))),
                "{size}"
            );
        }
    }

    #[test]
    fn rejects_a_compression_name_that_does_not_match_the_bytes() {
        let mut object = TestObject::new(1, KeyClass::W, Compression::None, b"not deflate");
        object.claim_compression = Some(Compression::Deflate);
        let (pack, target, keys, ids) = built(&[object]);
        let result = read(&pack, &target, &ids[0], &keys.keys());
        assert!(matches!(result, Err(ObjectReadError::BadCompression)));
    }

    #[test]
    fn rejects_a_deflate_bomb_without_allocating_its_output() {
        // 1 MiB of zeros compresses to about 1 KiB. The table says 10 bytes.
        let zeros = vec![0u8; 1 << 20];
        let mut object = TestObject::new(1, KeyClass::W, Compression::Deflate, &zeros);
        object.claim_unpacked_size = Some(10);
        let (pack, target, keys, ids) = built(&[object]);
        let result = read(&pack, &target, &ids[0], &keys.keys());
        assert!(matches!(result, Err(ObjectReadError::BadCompression)));
    }

    #[test]
    fn rejects_a_damaged_object_in_a_built_pack() {
        let keys = TestKeys::new(0x50);
        let objects = [TestObject::new(
            1,
            KeyClass::R,
            Compression::Deflate,
            &repetitive(),
        )];
        let (mut bytes, ids) = build_pack(&keys, &objects);
        let name = PackName::from_bytes(*blake3::hash(&bytes).as_bytes());
        let target = MemoryTarget::new();
        target.insert(&pack_path(&name), bytes.clone());
        let offset = block_on(Pack::open(&target, name, Some(&keys.keys())))
            .unwrap()
            .table()
            .entries[0]
            .offset as usize;
        // Change one byte of the ciphertext. The table is not changed.
        bytes[offset + 30] ^= 1;
        target.insert(&pack_path(&name), bytes);
        let pack = block_on(Pack::open(&target, name, Some(&keys.keys()))).unwrap();
        let result = read(&pack, &target, &ids[0], &keys.keys());
        assert!(matches!(result, Err(ObjectReadError::NotAuthentic)));
    }

    #[test]
    fn a_node_reads_w_objects_and_not_r_objects() {
        let objects = [
            TestObject::new(1, KeyClass::R, Compression::None, b"secret"),
            TestObject::new(2, KeyClass::W, Compression::None, b"structure"),
        ];
        let (pack, target, keys, ids) = built(&objects);
        let node = Keys::for_node(
            WriterKey::from_bytes(*keys.writer.as_bytes()),
            keys.read.public_key(),
        );
        assert_eq!(read(&pack, &target, &ids[1], &node).unwrap(), b"structure");
        assert!(matches!(
            read(&pack, &target, &ids[0], &node),
            Err(ObjectReadError::NoReadKey)
        ));
        // The owner reads both.
        assert_eq!(
            read(&pack, &target, &ids[0], &keys.keys()).unwrap(),
            b"secret"
        );
    }

    // ---- A pack with the cipher suite `none`

    use crate::test_util::build_pack_with;

    fn plain_objects() -> [TestObject; 4] {
        [
            TestObject::new(1, KeyClass::R, Compression::None, b"hello"),
            TestObject::new(1, KeyClass::R, Compression::Deflate, &repetitive()),
            TestObject::new(2, KeyClass::W, Compression::None, b"content object"),
            TestObject::new(2, KeyClass::W, Compression::Deflate, &repetitive()),
        ]
    }

    /// A pack with `none` in a target.
    fn plain_pack(bytes: Vec<u8>) -> (PackName, MemoryTarget) {
        let name = PackName::from_bytes(*blake3::hash(&bytes).as_bytes());
        let target = MemoryTarget::new();
        target.insert(&pack_path(&name), bytes);
        (name, target)
    }

    #[test]
    fn a_pack_with_none_opens_without_a_key_and_gives_every_object() {
        let keys = TestKeys::new(0x50);
        let objects = plain_objects();
        let (bytes, ids) = build_pack_with(CipherSuite::None, &keys, &objects);
        let (name, target) = plain_pack(bytes);
        let pack = block_on(Pack::open(&target, name, None)).unwrap();
        assert_eq!(pack.header().cipher_suite, CipherSuite::None);
        assert!(pack.seal().is_empty());
        assert!(pack.table().entries.iter().all(|e| e.key_class.is_none()));
        // The IDs are still keyed hashes in this step, so the reader needs the keys for
        // them. It needs no key to open the pack or to open an object.
        let reader_keys = keys.keys();
        for (object, id) in objects.iter().zip(&ids) {
            assert_eq!(
                read(&pack, &target, id, &reader_keys).unwrap(),
                object.stored
            );
        }
        // The reader of a node (no read key) reads an object that a sealed pack calls R.
        let node = Keys::for_node(
            WriterKey::from_bytes(*keys.writer.as_bytes()),
            keys.read.public_key(),
        );
        assert_eq!(read(&pack, &target, &ids[0], &node).unwrap(), b"hello");
    }

    #[test]
    fn the_pack_of_the_a12_vector_is_read_with_no_keys_at_all() {
        // Format.md A.12: a pack with `none`. Nothing is secret, and no hash uses a key, so
        // the reader needs no key to open it or to read an object.
        let bytes = unhex(PACK_NONE_HEX.trim());
        assert_eq!(
            PackName::from_bytes(*blake3::hash(&bytes).as_bytes()).to_string(),
            "6f2b163edc6db0a4ce5c552734ee030ffc4ddda452b88e0201e70eb3faa73161"
        );
        let (name, target) = plain_pack(bytes);
        let pack = block_on(Pack::open(&target, name, None)).unwrap();
        assert_eq!(pack.header().cipher_suite, CipherSuite::None);
        let no_keys = crate::NoKeys;
        let chunk = read(&pack, &target, &oid(A8_CHUNK_ID), &no_keys);
        assert_eq!(chunk.unwrap(), b"hello");
        let content = read(&pack, &target, &oid(A8_CONTENT_ID), &no_keys);
        assert_eq!(content.unwrap(), unhex(A8_CONTENT));
    }

    #[test]
    fn a_sealed_pack_needs_the_writer_key_and_a_pack_with_none_does_not() {
        let result = block_on(Pack::open(
            &target_with(unhex(PACK_HEX.trim())),
            name(),
            None,
        ));
        assert!(matches!(result, Err(PackOpenError::NeedsWriterKey)));
        // A writer key that is given for a pack with `none` is not used.
        let keys = TestKeys::new(0x50);
        let (bytes, _) = build_pack_with(CipherSuite::None, &keys, &plain_objects());
        let (name, target) = plain_pack(bytes);
        let other = WriterKey::from_bytes([1; 32]);
        assert!(block_on(Pack::open(&target, name, Some(&with_writer(other)))).is_ok());
    }

    #[test]
    fn a_changed_byte_in_a_pack_with_none_is_found() {
        let keys = TestKeys::new(0x50);
        let (good, ids) = build_pack_with(CipherSuite::None, &keys, &plain_objects());
        let header_len = Header::decode(&good).map(|_| 31).unwrap();
        let footer = good.len() - 24;
        let trailer = u64::from_le_bytes(good[footer..footer + 8].try_into().unwrap()) as usize;
        // The header, the trailer (the table and the check value) and the footer. The check
        // value finds a change in the header or in the table. The body is not read by `open`.
        for position in (0..header_len).chain(trailer..good.len()) {
            let mut bytes = good.clone();
            bytes[position] ^= 1;
            let (name, target) = plain_pack(bytes);
            assert!(
                block_on(Pack::open(&target, name, None)).is_err(),
                "byte {position}"
            );
        }
        // A changed byte in the body is found when the object is read: the object ID does
        // not fit.
        let mut bytes = good.clone();
        bytes[header_len + 2] ^= 1;
        let (name, target) = plain_pack(bytes);
        let pack = block_on(Pack::open(&target, name, None)).unwrap();
        let result = read(&pack, &target, &ids[0], &keys.keys());
        assert!(matches!(
            result,
            Err(ObjectReadError::IdMismatch | ObjectReadError::BadCompression)
        ));
    }

    #[test]
    fn a_wrong_check_value_is_a_damaged_pack() {
        let keys = TestKeys::new(0x50);
        let (mut bytes, _) = build_pack_with(CipherSuite::None, &keys, &plain_objects());
        // The last byte of the check value is the byte before the footer.
        let last = bytes.len() - 24 - 1;
        bytes[last] ^= 1;
        let (name, target) = plain_pack(bytes);
        let result = block_on(Pack::open(&target, name, None));
        assert!(matches!(result, Err(PackOpenError::BadCheckValue)));
    }

    #[test]
    fn a_pack_with_none_and_a_pack_key_is_rejected() {
        // A pack whose header says `none` but whose trailer is a sealed trailer is malformed.
        let keys = TestKeys::new(0x50);
        let (sealed, _) = build_pack(&keys, &plain_objects());
        let mut bytes = sealed.clone();
        let header_len = Header::len_from_prefix(&bytes).unwrap();
        let none_header = Header::new(PackClass::Data, CipherSuite::None)
            .encode()
            .unwrap();
        bytes.splice(..header_len, none_header);
        let (name, target) = plain_pack(bytes);
        assert!(block_on(Pack::open(&target, name, Some(&keys.keys()))).is_err());
    }
}
