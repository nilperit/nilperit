//! Building a pack (format.md 6.7).
//!
//! A [`PackBuilder`] takes stored objects, one by one, and puts them into the body of a
//! pack. A [`PackCipher`] says how: [`Plain`] stores them as they are (the cipher suite
//! `none`, for a journal), and the vault crate has the cipher that seals them. The builder
//! does not link the crypto crate (ADR 0014, ADR 0020).
//! [`PackBuilder::finish`] writes the header, the object table, the seal or the check value,
//! and the footer, and gives the bytes of the whole pack and its name.
//!
//! The builder does not decide how big a pack is, or which objects go together
//! (format.md 6.1, 6.2). The caller reads [`PackBuilder::len`] and finishes the
//! pack when it is big enough.

use nilperit_format::MAX_OBJECT_SIZE;
use nilperit_format::pack::{CipherSuite, check_value};
use nilperit_format::{
    Compression, Footer, Header, KeyClass, ObjectId, ObjectTable, ObjectTableEntry, PackClass,
    PackError, PackName, Trailer,
};
use rand_core::CryptoRng;
use std::collections::BTreeSet;
use std::fmt;

/// A size of an object as the object table has it, or `TooLarge` when it is above the limit
/// of format.md 6.7.6. A reader rejects the whole pack of an object above the limit, so a
/// writer must never make one.
fn object_size(length: usize) -> Result<u32, BuildError> {
    u32::try_from(length)
        .ok()
        .filter(|size| *size <= MAX_OBJECT_SIZE)
        .ok_or(BuildError::TooLarge)
}

/// Why a pack could not be built.
#[derive(Debug)]
pub enum BuildError {
    /// The object type is not an object in a pack, so it has no key class.
    UnknownType(u32),
    /// An object is 4 GiB or larger (format.md 6.7.6).
    TooLarge,
    /// The cipher failed to protect an object, the table, or the pack key. The text says what
    /// failed, and never has a key.
    Cipher(String),
    /// A part of the pack breaks a rule of the format.
    Format(PackError),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownType(t) => write!(f, "object type {t} is not an object in a pack"),
            Self::TooLarge => f.write_str("the object is too large for a pack"),
            Self::Cipher(what) => write!(f, "the cipher failed: {what}"),
            Self::Format(e) => write!(f, "the pack is not valid: {e}"),
        }
    }
}

impl std::error::Error for BuildError {}

impl From<PackError> for BuildError {
    fn from(e: PackError) -> Self {
        Self::Format(e)
    }
}

/// A finished pack.
#[derive(Debug)]
pub struct BuiltPack {
    /// The name of the pack: the BLAKE3 hash of `bytes` (format.md 6.4).
    pub name: PackName,
    /// The class of the pack (format.md 6.2). A commit writes data packs first.
    pub class: PackClass,
    /// The bytes of the whole pack file.
    pub bytes: Vec<u8>,
    /// The objects in the pack, in the order of the body, with their types.
    pub objects: Vec<(ObjectId, u32)>,
}

/// How the objects of a pack are protected (format.md 3.3). The builder gives each object to
/// the cipher, and asks it for the trailer at the end.
pub trait PackCipher {
    /// The cipher suite of the packs that this cipher makes.
    fn suite(&self) -> CipherSuite;

    /// Packs one object: the bytes that go into the body (format.md 6.7.2). `bytes` are the
    /// compressed stored bytes. `aad` is the object ID and the type ID (format.md 6.7.2.3).
    /// The key class says which key a sealed pack uses.
    fn pack_object<R: CryptoRng>(
        &mut self,
        key_class: KeyClass,
        aad: &[u8; 36],
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, BuildError>;

    /// The sealed pack key, for a pack with R objects (format.md 3.3.2.2), or an empty vector.
    /// `header_hash` is the BLAKE3 hash of the header.
    fn seal<R: CryptoRng>(
        &mut self,
        header_hash: &[u8; 32],
        rng: &mut R,
    ) -> Result<Vec<u8>, BuildError>;

    /// The trailer of the pack (format.md 6.7.3): `table` is the plaintext of the object
    /// table, and `seal` is what [`PackCipher::seal`] gave.
    fn trailer<R: CryptoRng>(
        &mut self,
        header: &[u8],
        seal: &[u8],
        table: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, BuildError>;
}

/// The cipher suite `none`: the objects are stored as they are, and the trailer ends with a
/// check value (format.md 3.3.1.2, 6.7.3.4). It needs no key and no randomness.
#[derive(Clone, Copy, Debug, Default)]
pub struct Plain;

impl PackCipher for Plain {
    fn suite(&self) -> CipherSuite {
        CipherSuite::None
    }

    fn pack_object<R: CryptoRng>(
        &mut self,
        _: KeyClass,
        _: &[u8; 36],
        bytes: &[u8],
        _: &mut R,
    ) -> Result<Vec<u8>, BuildError> {
        Ok(bytes.to_vec())
    }

    fn seal<R: CryptoRng>(&mut self, _: &[u8; 32], _: &mut R) -> Result<Vec<u8>, BuildError> {
        Ok(Vec::new())
    }

    fn trailer<R: CryptoRng>(
        &mut self,
        header: &[u8],
        _: &[u8],
        table: &[u8],
        _: &mut R,
    ) -> Result<Vec<u8>, BuildError> {
        Ok(Trailer::encode_plain(table, &check_value(header, table))?)
    }
}

/// Collects objects for one pack.
pub struct PackBuilder<C = Plain> {
    cipher: C,
    class: PackClass,
    body: Vec<u8>,
    // The offsets count from the start of the body: the length of the header is
    // not known before `finish`.
    entries: Vec<ObjectTableEntry>,
    seen: BTreeSet<ObjectId>,
}

impl PackBuilder<Plain> {
    /// Starts an empty pack of a class, for a journal (the cipher suite `none`).
    pub fn plain(class: PackClass) -> Self {
        Self::with_cipher(Plain, class)
    }
}

impl<C: PackCipher> PackBuilder<C> {
    /// Starts an empty pack of a class with this cipher.
    pub fn with_cipher(cipher: C, class: PackClass) -> Self {
        Self {
            cipher,
            class,
            body: Vec::new(),
            entries: Vec::new(),
            seen: BTreeSet::new(),
        }
    }

    /// The size of the body so far, in bytes.
    pub fn len(&self) -> usize {
        self.body.len()
    }

    /// Whether the pack has no object yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether the pack has this object.
    pub fn contains(&self, id: &ObjectId) -> bool {
        self.seen.contains(id)
    }

    /// Adds an object and returns its object ID.
    ///
    /// `stored` is the stored bytes (format.md 4.7.2): the encoded envelope, or the
    /// plaintext of a chunk. The key class comes from the type (format.md 5.1.4
    /// and others). When `compress` is true, the builder tries DEFLATE and keeps
    /// the result only when it is smaller (format.md 6.6.5).
    ///
    /// An object that the pack already has is not added again, because an object
    /// ID occurs once in a pack (format.md 6.7.3.5).
    pub fn add<R: CryptoRng>(
        &mut self,
        object_type: u32,
        stored: &[u8],
        compress: bool,
        rng: &mut R,
    ) -> Result<ObjectId, BuildError> {
        let key_class =
            KeyClass::of_type(object_type).ok_or(BuildError::UnknownType(object_type))?;
        // Before the hash and the encryption: an object that is too large costs nothing.
        let unpacked_size = object_size(stored.len())?;
        let id = ObjectId::from_bytes(nilperit_format::hash::object_id(object_type, stored));
        if self.seen.contains(&id) {
            return Ok(id);
        }

        let (compression, compressed) = if compress {
            let deflated = miniz_oxide::deflate::compress_to_vec(stored, 6);
            if deflated.len() < stored.len() {
                (Compression::Deflate, Some(deflated))
            } else {
                (Compression::None, None)
            }
        } else {
            (Compression::None, None)
        };
        let to_pack = compressed.as_deref().unwrap_or(stored);

        // The associated data of a packed object: the object ID and the type ID.
        let mut aad = [0u8; 36];
        aad[..32].copy_from_slice(id.as_bytes());
        aad[32..].copy_from_slice(&object_type.to_le_bytes());
        let packed = self.cipher.pack_object(key_class, &aad, to_pack, rng)?;
        let packed_size = object_size(packed.len())?;

        self.entries.push(ObjectTableEntry {
            object_id: id,
            object_type,
            key_class: (self.cipher.suite() == CipherSuite::Sealed).then_some(key_class),
            offset: self.body.len() as u64,
            packed_size,
            compression,
            unpacked_size,
        });
        self.body.extend_from_slice(&packed);
        self.seen.insert(id);
        Ok(id)
    }

    /// Writes the header, the object table, the seal (sealed pack) or the check value (pack
    /// with `none`), and the footer.
    ///
    /// A pack without objects is valid (format.md 6.7.3.6).
    pub fn finish<R: CryptoRng>(mut self, rng: &mut R) -> Result<BuiltPack, BuildError> {
        let suite = self.cipher.suite();
        // The header names the cipher suite. A sealed pack without R objects has no seal.
        let header = Header::new(self.class, suite).encode()?;
        let header_hash = *blake3::hash(&header).as_bytes();

        let seal = self.cipher.seal(&header_hash, rng)?;

        // The offsets of the table count from the start of the file.
        let header_len = header.len() as u64;
        let entries: Vec<ObjectTableEntry> = self
            .entries
            .iter()
            .map(|entry| ObjectTableEntry {
                offset: entry.offset + header_len,
                ..entry.clone()
            })
            .collect();
        let objects: Vec<(ObjectId, u32)> = entries
            .iter()
            .map(|entry| (entry.object_id, entry.object_type))
            .collect();
        let trailer_offset = header_len + self.body.len() as u64;

        let table = ObjectTable { entries };
        // The checks that a reader makes (format.md 6.7.3.5), before anything is written.
        table.validate(header.len(), trailer_offset, seal.len(), suite)?;
        let plain_table = table.encode(suite)?;
        let trailer = self.cipher.trailer(&header, &seal, &plain_table, rng)?;
        let footer = Footer {
            trailer_offset,
            trailer_size: u32::try_from(trailer.len()).map_err(|_| BuildError::TooLarge)?,
            format_version: nilperit_format::pack::FORMAT_VERSION,
        };

        let mut bytes = header;
        bytes.extend_from_slice(&self.body);
        bytes.extend_from_slice(&trailer);
        bytes.extend_from_slice(&footer.encode());
        let name = PackName::from_bytes(*blake3::hash(&bytes).as_bytes());
        Ok(BuiltPack {
            name,
            class: self.class,
            bytes,
            objects,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{TestRng, block_on};
    use nilperit_format::object_type::{CHUNK, CONTENT_OBJECT, DELTA_ENTRY, ITEM_RECORD};
    use nilperit_reader::layout::pack_path;
    use nilperit_reader::{MemoryTarget, NoKeys, ObjectReadError, Pack};

    #[test]
    fn an_object_above_the_limit_is_too_large_and_the_limit_itself_is_not() {
        let limit = MAX_OBJECT_SIZE as usize;
        assert_eq!(object_size(0).unwrap(), 0);
        assert_eq!(object_size(limit).unwrap(), MAX_OBJECT_SIZE);
        assert!(matches!(object_size(limit + 1), Err(BuildError::TooLarge)));
        assert!(matches!(
            object_size(u32::MAX as usize),
            Err(BuildError::TooLarge)
        ));
        assert!(matches!(object_size(usize::MAX), Err(BuildError::TooLarge)));
    }

    /// Opens a built pack with the reader, with no key.
    fn open(pack: &BuiltPack) -> (MemoryTarget, Pack) {
        let target = MemoryTarget::new();
        target.insert(&pack_path(&pack.name), pack.bytes.clone());
        let opened = block_on(Pack::open(&target, pack.name, None)).expect("the pack opens");
        (target, opened)
    }

    fn read(
        target: &MemoryTarget,
        pack: &Pack,
        id: &ObjectId,
        object_type: u32,
    ) -> Result<Vec<u8>, ObjectReadError> {
        block_on(pack.read_object(target, id, object_type, &NoKeys))
    }

    fn repetitive() -> Vec<u8> {
        b"nilperit ".repeat(1000)
    }

    #[test]
    fn the_reader_reads_every_object_back_with_no_key() {
        let mut rng = TestRng::new(1);
        let mut builder = PackBuilder::plain(PackClass::Data);
        let objects: Vec<(u32, Vec<u8>, bool)> = vec![
            (CHUNK, b"hello".to_vec(), false),
            (CHUNK, repetitive(), true),
            (CONTENT_OBJECT, b"content object".to_vec(), false),
            (DELTA_ENTRY, repetitive(), true),
            (ITEM_RECORD, b"item record".to_vec(), true),
            (CHUNK, Vec::new(), true),
        ];
        let ids: Vec<ObjectId> = objects
            .iter()
            .map(|(t, bytes, compress)| builder.add(*t, bytes, *compress, &mut rng).unwrap())
            .collect();
        let pack = builder.finish(&mut rng).unwrap();
        assert_eq!(pack.objects.len(), objects.len());
        assert_eq!(pack.name.as_bytes(), blake3::hash(&pack.bytes).as_bytes());

        let (target, opened) = open(&pack);
        assert_eq!(opened.header().cipher_suite, CipherSuite::None);
        assert!(opened.seal().is_empty());
        for ((object_type, bytes, _), id) in objects.iter().zip(&ids) {
            assert_eq!(&read(&target, &opened, id, *object_type).unwrap(), bytes);
        }
    }

    #[test]
    fn a_pack_with_none_has_no_key_class_and_stores_the_bytes_as_they_are() {
        let mut rng = TestRng::new(2);
        let mut builder = PackBuilder::plain(PackClass::Data);
        for object_type in [CHUNK, CONTENT_OBJECT, ITEM_RECORD, DELTA_ENTRY] {
            builder
                .add(object_type, b"visible bytes", false, &mut rng)
                .unwrap();
        }
        let pack = builder.finish(&mut rng).unwrap();
        assert!(pack.bytes.windows(13).any(|w| w == b"visible bytes"));
        let (_, opened) = open(&pack);
        assert!(opened.table().entries.iter().all(|e| e.key_class.is_none()));
    }

    #[test]
    fn rejects_a_type_that_is_not_an_object_in_a_pack() {
        let mut rng = TestRng::new(3);
        let mut builder = PackBuilder::plain(PackClass::Data);
        // The object table (3), the snapshot header (6), and an unknown type.
        for object_type in [3, 6, 0, 99] {
            let result = builder.add(object_type, b"x", false, &mut rng);
            assert!(matches!(result, Err(BuildError::UnknownType(t)) if t == object_type));
        }
        assert!(builder.is_empty());
    }

    #[test]
    fn an_object_that_the_pack_has_is_not_added_again() {
        let mut rng = TestRng::new(4);
        let mut builder = PackBuilder::plain(PackClass::Data);
        let first = builder.add(CHUNK, b"same", false, &mut rng).unwrap();
        let size = builder.len();
        let second = builder.add(CHUNK, b"same", true, &mut rng).unwrap();
        assert_eq!(first, second);
        assert_eq!(builder.len(), size);
        assert!(builder.contains(&first));
        // The same bytes with another type are another object.
        let other = builder.add(ITEM_RECORD, b"same", false, &mut rng).unwrap();
        assert_ne!(first, other);
        let pack = builder.finish(&mut rng).unwrap();
        assert_eq!(pack.objects.len(), 2);
        open(&pack);
    }

    #[test]
    fn compression_is_kept_only_when_it_is_smaller() {
        let mut rng = TestRng::new(5);
        let mut builder = PackBuilder::plain(PackClass::Data);
        let small = builder.add(CHUNK, &repetitive(), true, &mut rng).unwrap();
        // Bytes that DEFLATE cannot make smaller.
        let noise: Vec<u8> = (0..500).map(|_| rng.step() as u8).collect();
        let big = builder.add(CHUNK, &noise, true, &mut rng).unwrap();
        let plain = builder
            .add(CHUNK, &b"abcabcabcabcabc".repeat(50), false, &mut rng)
            .unwrap();
        let (_, opened) = open(&builder.finish(&mut rng).unwrap());
        let compression = |id: &ObjectId| {
            opened
                .table()
                .entries
                .iter()
                .find(|e| e.object_id == *id)
                .map(|e| (e.compression, e.packed_size, e.unpacked_size))
                .unwrap()
        };
        let (c, packed, unpacked) = compression(&small);
        assert_eq!(c, Compression::Deflate);
        assert!(packed < unpacked);
        // No nonce and no tag: the packed size of an object that stays as it is is its size.
        assert_eq!(compression(&big), (Compression::None, 500, 500));
        // Without the request the object stays as it is.
        assert_eq!(compression(&plain).0, Compression::None);
    }

    #[test]
    fn a_pack_without_objects_is_valid() {
        let mut rng = TestRng::new(8);
        let builder = PackBuilder::plain(PackClass::Data);
        assert!(builder.is_empty());
        let (_, opened) = open(&builder.finish(&mut rng).unwrap());
        assert!(opened.table().entries.is_empty());
    }

    #[test]
    fn nothing_is_random_in_a_pack_with_none() {
        // The bytes depend only on the objects, not on the randomness.
        let build = |seed: u64| {
            let mut rng = TestRng::new(seed);
            let mut builder = PackBuilder::plain(PackClass::Data);
            builder.add(CHUNK, b"a", true, &mut rng).unwrap();
            builder.add(CONTENT_OBJECT, b"b", false, &mut rng).unwrap();
            builder.finish(&mut rng).unwrap()
        };
        let (a, b) = (build(1), build(2));
        assert_eq!(a.bytes, b.bytes);
        assert_eq!(a.name, b.name);
    }

    #[test]
    fn makes_the_pack_of_the_appendix_a12_byte_for_byte() {
        // Format.md A.12, made with other software (the file of A.12.4). The chunk is
        // compressed there although the stream is longer than `hello`: the builder keeps a
        // chunk as it is when DEFLATE does not make it smaller (format.md 6.6.5), so the
        // body differs in the chunk. The content object and the IDs are the same.
        let a12 = include_str!("../../fuzz/vectors/a12_4_pack_none.hex").trim();
        let a12: Vec<u8> = (0..a12.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&a12[i..i + 2], 16).unwrap())
            .collect();
        let mut rng = TestRng::new(9);
        let mut builder = PackBuilder::plain(PackClass::Data);
        let chunk_id = builder.add(CHUNK, b"hello", false, &mut rng).unwrap();
        // The content object of A.8.3: the chunk ID, the size 5, the content hash of `hello`
        // and the profile 1.
        let mut hasher = nilperit_format::ContentHasher::new();
        hasher.update(b"hello");
        let content = nilperit_format::ContentObject {
            chunks: vec![chunk_id],
            size: 5,
            content_hash: nilperit_format::ContentHash::from_bytes(hasher.finalize()),
            chunking_profile: 1,
        };
        let stored = content.encode().unwrap();
        builder
            .add(CONTENT_OBJECT, &stored, false, &mut rng)
            .unwrap();
        // The vector has the same header (31 bytes) and, after the 7 bytes of the compressed
        // chunk, the content object of 82 bytes.
        let pack = builder.finish(&mut rng).unwrap();
        assert_eq!(pack.bytes[..31], a12[..31]);
        assert_eq!(pack.bytes[31 + 5..31 + 5 + 82], a12[31 + 7..31 + 7 + 82]);
    }
}
