//! Building a pack (format.md 6.7).
//!
//! A [`PackBuilder`] takes stored objects, one by one, and puts them into the body of a
//! pack: encrypted in a sealed pack, and as they are in a pack with the cipher suite `none`.
//! [`PackBuilder::finish`] writes the header, the object table, the seal (sealed pack) or
//! the check value (pack with `none`), and the footer, and gives the bytes of the whole pack
//! and its name.
//!
//! The builder does not decide how big a pack is, or which objects go together
//! (format.md 6.1, 6.2). The caller reads [`PackBuilder::len`] and finishes the
//! pack when it is big enough.

use crate::credential::Credential;
use nilperit_crypto::{AeadKey, CryptoRng, SealError, encrypt, seal_pack_key};
use nilperit_format::MAX_OBJECT_SIZE;
use nilperit_format::pack::{CipherSuite, PACKED_OBJECT_OVERHEAD, check_value};
use nilperit_format::{
    Compression, Footer, Header, KeyClass, ObjectId, ObjectTable, ObjectTableEntry, PackClass,
    PackError, PackName, Trailer,
};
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
    /// A sealed pack needs a credential, and the builder has none.
    NoCredential,
    /// The encryption failed.
    Encryption,
    /// The seal failed.
    Seal(SealError),
    /// A part of the pack breaks a rule of the format.
    Format(PackError),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownType(t) => write!(f, "object type {t} is not an object in a pack"),
            Self::TooLarge => f.write_str("the object is too large for a pack"),
            Self::NoCredential => f.write_str("a sealed pack needs a credential"),
            Self::Encryption => f.write_str("the encryption failed"),
            Self::Seal(e) => write!(f, "the seal failed: {e}"),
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

/// Collects objects for one pack.
pub struct PackBuilder<'a> {
    credential: Option<&'a Credential>,
    class: PackClass,
    suite: CipherSuite,
    // The key of R objects. It exists after the first R object.
    pack_key: Option<AeadKey>,
    body: Vec<u8>,
    // The offsets count from the start of the body: the length of the header is
    // not known before `finish`.
    entries: Vec<ObjectTableEntry>,
    seen: BTreeSet<ObjectId>,
}

impl<'a> PackBuilder<'a> {
    /// Starts an empty sealed pack of a class.
    pub fn new(credential: &'a Credential, class: PackClass) -> Self {
        Self::with_suite(Some(credential), class, CipherSuite::Sealed)
    }

    /// Starts an empty pack of a class with this cipher suite. A pack with `none` stores the
    /// objects as they are, and needs no credential. A sealed pack needs one: without it,
    /// `add` and `finish` give `NoCredential`.
    pub fn with_suite(
        credential: Option<&'a Credential>,
        class: PackClass,
        suite: CipherSuite,
    ) -> Self {
        Self {
            credential,
            class,
            suite,
            pack_key: None,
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
        let to_encrypt = compressed.as_deref().unwrap_or(stored);

        let packed = match self.suite {
            CipherSuite::Sealed => {
                let credential = self.credential.ok_or(BuildError::NoCredential)?;
                let key = match key_class {
                    KeyClass::W => credential.writer().pack_object_key(),
                    KeyClass::R => {
                        let pack_key = self.pack_key.get_or_insert_with(|| AeadKey::generate(rng));
                        AeadKey::from_bytes(*pack_key.as_bytes())
                    }
                };
                let mut aad = [0u8; 36];
                aad[..32].copy_from_slice(id.as_bytes());
                aad[32..].copy_from_slice(&object_type.to_le_bytes());
                let packed =
                    encrypt(&key, &aad, to_encrypt, rng).map_err(|_| BuildError::Encryption)?;
                debug_assert_eq!(
                    packed.len(),
                    to_encrypt.len() + PACKED_OBJECT_OVERHEAD as usize
                );
                packed
            }
            // A pack with `none`: the packed bytes are the compressed bytes.
            CipherSuite::None => to_encrypt.to_vec(),
        };
        let packed_size = object_size(packed.len())?;

        self.entries.push(ObjectTableEntry {
            object_id: id,
            object_type,
            key_class: (self.suite == CipherSuite::Sealed).then_some(key_class),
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
    pub fn finish<R: CryptoRng>(self, rng: &mut R) -> Result<BuiltPack, BuildError> {
        // The header names the cipher suite. A sealed pack without R objects has no seal.
        let header = Header::new(self.class, self.suite).encode()?;
        let header_hash = *blake3::hash(&header).as_bytes();

        let seal = match (&self.pack_key, self.suite) {
            (Some(pack_key), CipherSuite::Sealed) => seal_pack_key(
                self.credential
                    .ok_or(BuildError::NoCredential)?
                    .read_public_key(),
                pack_key,
                &header_hash,
                rng,
            )
            .map_err(BuildError::Seal)?,
            _ => Vec::new(),
        };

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
        table.validate(header.len(), trailer_offset, seal.len(), self.suite)?;
        let plain_table = table.encode(self.suite)?;
        let trailer = match self.suite {
            CipherSuite::Sealed => {
                let credential = self.credential.ok_or(BuildError::NoCredential)?;
                let packed_table = encrypt(
                    &credential.writer().pack_table_key(),
                    &header_hash,
                    &plain_table,
                    rng,
                )
                .map_err(|_| BuildError::Encryption)?;
                Trailer::encode_sealed(&seal, &packed_table)?
            }
            CipherSuite::None => {
                Trailer::encode_plain(&plain_table, &check_value(&header, &plain_table))?
            }
        };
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
    use crate::test_util::{TestRng, block_on, unhex};
    use nilperit_crypto::Keys;
    use nilperit_crypto::{RootSeed, WriterKey};
    use nilperit_format::object_type::{CHUNK, CONTENT_OBJECT, DELTA_ENTRY, ITEM_RECORD};
    use nilperit_reader::layout::pack_path;
    use nilperit_reader::{MemoryTarget, ObjectReadError, Pack};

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

    fn seed() -> RootSeed {
        RootSeed::from_bytes([7; 32])
    }

    /// Opens a built pack with the reader and returns what the reader needs.
    fn open(pack: &BuiltPack) -> (MemoryTarget, Pack, Keys) {
        let seed = seed();
        let target = MemoryTarget::new();
        target.insert(&pack_path(&pack.name), pack.bytes.clone());
        let opened = block_on(Pack::open(
            &target,
            pack.name,
            Some(&Keys::from_seed(&seed)),
        ))
        .expect("the pack opens");
        (target, opened, nilperit_crypto::Keys::from_seed(&seed))
    }

    fn read(
        target: &MemoryTarget,
        pack: &Pack,
        keys: &Keys,
        id: &ObjectId,
        object_type: u32,
    ) -> Result<Vec<u8>, ObjectReadError> {
        block_on(pack.read_object(target, id, object_type, keys))
    }

    fn repetitive() -> Vec<u8> {
        b"nilperit ".repeat(1000)
    }

    #[test]
    fn the_reader_reads_every_object_back() {
        let credential = Credential::from_seed(&seed());
        let mut rng = TestRng::new(1);
        let mut builder = PackBuilder::new(&credential, PackClass::Data);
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

        let (target, opened, keys) = open(&pack);
        for ((object_type, bytes, _), id) in objects.iter().zip(&ids) {
            assert_eq!(
                &read(&target, &opened, &keys, id, *object_type).unwrap(),
                bytes
            );
        }
    }

    #[test]
    fn the_key_class_follows_the_type() {
        let credential = Credential::from_seed(&seed());
        let mut rng = TestRng::new(2);
        let mut builder = PackBuilder::new(&credential, PackClass::Data);
        for object_type in [CHUNK, CONTENT_OBJECT, ITEM_RECORD, DELTA_ENTRY] {
            builder.add(object_type, b"x", false, &mut rng).unwrap();
        }
        let (_, opened, _) = open(&builder.finish(&mut rng).unwrap());
        let classes: Vec<_> = opened
            .table()
            .entries
            .iter()
            .map(|e| (e.object_type, e.key_class))
            .collect();
        assert_eq!(
            classes,
            [
                (CHUNK, Some(KeyClass::R)),
                (CONTENT_OBJECT, Some(KeyClass::W)),
                (ITEM_RECORD, Some(KeyClass::R)),
                (DELTA_ENTRY, Some(KeyClass::W)),
            ]
        );
    }

    #[test]
    fn rejects_a_type_that_is_not_an_object_in_a_pack() {
        let credential = Credential::from_seed(&seed());
        let mut rng = TestRng::new(3);
        let mut builder = PackBuilder::new(&credential, PackClass::Data);
        // The object table (3), the snapshot header (6), and an unknown type.
        for object_type in [3, 6, 0, 99] {
            let result = builder.add(object_type, b"x", false, &mut rng);
            assert!(matches!(result, Err(BuildError::UnknownType(t)) if t == object_type));
        }
        assert!(builder.is_empty());
    }

    #[test]
    fn an_object_that_the_pack_has_is_not_added_again() {
        let credential = Credential::from_seed(&seed());
        let mut rng = TestRng::new(4);
        let mut builder = PackBuilder::new(&credential, PackClass::Data);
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
        let credential = Credential::from_seed(&seed());
        let mut rng = TestRng::new(5);
        let mut builder = PackBuilder::new(&credential, PackClass::Data);
        let small = builder.add(CHUNK, &repetitive(), true, &mut rng).unwrap();
        // Bytes that DEFLATE cannot make smaller.
        let noise: Vec<u8> = (0..500).map(|_| rng.step() as u8).collect();
        let big = builder.add(CHUNK, &noise, true, &mut rng).unwrap();
        let plain = builder
            .add(CHUNK, &b"abcabcabcabcabc".repeat(50), false, &mut rng)
            .unwrap();
        let (_, opened, _) = open(&builder.finish(&mut rng).unwrap());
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
        assert_eq!(compression(&big), (Compression::None, 540, 500));
        // Without the request the object stays as it is.
        assert_eq!(compression(&plain).0, Compression::None);
    }

    #[test]
    fn a_pack_with_only_w_objects_has_no_seal() {
        let credential = Credential::from_seed(&seed());
        let mut rng = TestRng::new(6);
        let mut builder = PackBuilder::new(&credential, PackClass::Data);
        let id = builder
            .add(CONTENT_OBJECT, b"only W", false, &mut rng)
            .unwrap();
        let (target, opened, keys) = open(&builder.finish(&mut rng).unwrap());
        assert!(opened.seal().is_empty());
        // The header names the cipher suite whatever the objects are.
        assert_eq!(opened.header().cipher_suite, CipherSuite::Sealed);
        assert_eq!(
            read(&target, &opened, &keys, &id, CONTENT_OBJECT).unwrap(),
            b"only W"
        );
    }

    #[test]
    fn a_pack_with_an_r_object_has_a_seal_that_only_the_read_key_opens() {
        let credential = Credential::from_seed(&seed());
        let mut rng = TestRng::new(7);
        let mut builder = PackBuilder::new(&credential, PackClass::Metadata);
        let id = builder.add(CHUNK, b"secret", false, &mut rng).unwrap();
        let pack = builder.finish(&mut rng).unwrap();
        let (target, opened, keys) = open(&pack);
        assert_eq!(opened.seal().len(), nilperit_crypto::seal::SEAL_SIZE);
        assert_eq!(opened.header().cipher_suite, CipherSuite::Sealed);
        assert_eq!(opened.header().class, PackClass::Metadata);
        // A reader with another read key cannot open the R object.
        let other = RootSeed::from_bytes([8; 32]);
        let wrong = Keys::new(
            WriterKey::from_bytes(*seed().writer_key().as_bytes()),
            other.read_key(),
        );
        assert!(matches!(
            read(&target, &opened, &wrong, &id, CHUNK),
            Err(ObjectReadError::Seal)
        ));
        assert_eq!(
            read(&target, &opened, &keys, &id, CHUNK).unwrap(),
            b"secret"
        );
    }

    #[test]
    fn a_pack_with_none_stores_the_objects_as_they_are_and_needs_no_key_to_open() {
        let credential = Credential::from_seed(&seed());
        let mut rng = TestRng::new(11);
        let mut builder = PackBuilder::with_suite(None, PackClass::Data, CipherSuite::None);
        let chunk = builder.add(CHUNK, b"secret", false, &mut rng).unwrap();
        let content = builder
            .add(CONTENT_OBJECT, &repetitive(), true, &mut rng)
            .unwrap();
        let pack = builder.finish(&mut rng).unwrap();

        // The bytes of a stored object are in the pack: there is no encryption.
        assert!(
            pack.bytes
                .windows(b"secret".len())
                .any(|window| window == b"secret")
        );

        let seed = seed();
        let target = MemoryTarget::new();
        target.insert(&pack_path(&pack.name), pack.bytes.clone());
        let opened = block_on(Pack::open(&target, pack.name, None)).expect("the pack opens");
        assert_eq!(opened.header().cipher_suite, CipherSuite::None);
        assert!(opened.seal().is_empty());
        assert!(
            opened
                .table()
                .entries
                .iter()
                .all(|entry| entry.key_class.is_none())
        );
        let keys = nilperit_crypto::Keys::from_seed(&seed);
        assert_eq!(
            read(&target, &opened, &keys, &chunk, CHUNK).unwrap(),
            b"secret"
        );
        assert_eq!(
            read(&target, &opened, &keys, &content, CONTENT_OBJECT).unwrap(),
            repetitive()
        );
        // An object has the same ID in a pack with `none` and in a sealed pack.
        let mut sealed = PackBuilder::new(&credential, PackClass::Data);
        assert_eq!(
            sealed.add(CHUNK, b"secret", false, &mut rng).unwrap(),
            chunk
        );
        // A pack with `none` is smaller: no nonce, no tag, no seal.
        let sealed = sealed.finish(&mut rng).unwrap();
        assert!(pack.bytes.len() < sealed.bytes.len());
    }

    #[test]
    fn a_pack_with_none_is_the_same_for_the_same_objects() {
        // Nothing is random in a pack with `none`: the bytes depend only on the objects.
        let build = |seed: u64| {
            let mut rng = TestRng::new(seed);
            let mut builder = PackBuilder::with_suite(None, PackClass::Data, CipherSuite::None);
            builder.add(CHUNK, b"a", true, &mut rng).unwrap();
            builder.add(CONTENT_OBJECT, b"b", false, &mut rng).unwrap();
            builder.finish(&mut rng).unwrap()
        };
        let (a, b) = (build(1), build(2));
        assert_eq!(a.bytes, b.bytes);
        assert_eq!(a.name, b.name);
    }

    #[test]
    fn a_pack_without_objects_is_valid() {
        let credential = Credential::from_seed(&seed());
        let mut rng = TestRng::new(8);
        let builder = PackBuilder::new(&credential, PackClass::Data);
        assert!(builder.is_empty());
        let (_, opened, _) = open(&builder.finish(&mut rng).unwrap());
        assert!(opened.table().entries.is_empty());
    }

    #[test]
    fn the_same_objects_and_randomness_make_the_same_pack() {
        let credential = Credential::from_seed(&seed());
        let build = || {
            let mut rng = TestRng::new(9);
            let mut builder = PackBuilder::new(&credential, PackClass::Data);
            builder.add(CHUNK, b"a", true, &mut rng).unwrap();
            builder.add(CONTENT_OBJECT, b"b", false, &mut rng).unwrap();
            builder.finish(&mut rng).unwrap()
        };
        let (a, b) = (build(), build());
        assert_eq!(a.bytes, b.bytes);
        assert_eq!(a.name, b.name);
        // Other randomness gives other nonces, so other bytes and another name.
        let mut rng = TestRng::new(10);
        let mut builder = PackBuilder::new(&credential, PackClass::Data);
        builder.add(CHUNK, b"a", true, &mut rng).unwrap();
        builder.add(CONTENT_OBJECT, b"b", false, &mut rng).unwrap();
        assert_ne!(builder.finish(&mut rng).unwrap().bytes, a.bytes);
    }

    #[test]
    fn makes_the_body_of_the_appendix_pack() {
        // Format.md A.8, made with other software. The keys and the nonces are those of A.8.2.
        // The header, the seal and the table differ, because the vector has a placeholder seal
        // and compresses the chunk. The content object must be the same.
        let writer = WriterKey::from_bytes(std::array::from_fn(|i| 0x20 + i as u8));
        let credential = Credential::new(writer, seed().read_key().public_key());

        // The random bytes that the builder asks for, in order: the pack key
        // `40 .. 5f`, the nonce of the chunk, the nonce of the content object.
        let mut script: Vec<u8> = (0x40..0x60).collect();
        script.extend([0x01; 24]);
        script.extend([0x02; 24]);
        let mut rng = TestRng::scripted(script);

        let content = unhex(
            "a30002010102a401815820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563102050358204a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac0401",
        );
        let mut builder = PackBuilder::new(&credential, PackClass::Data);
        // A.8 compresses the chunk, although the stream (7 bytes) is longer than
        // `hello` (5 bytes). The builder keeps a chunk uncompressed when DEFLATE
        // does not make it smaller (format.md 6.6.5), so here it stores 5 bytes.
        let chunk_id = builder.add(CHUNK, b"hello", true, &mut rng).unwrap();
        let content_id = builder
            .add(CONTENT_OBJECT, &content, false, &mut rng)
            .unwrap();
        assert_eq!(
            chunk_id.as_bytes()[..],
            unhex("eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc985631")[..]
        );
        assert_eq!(
            content_id.as_bytes()[..],
            unhex("844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1")[..]
        );
        let pack = builder.finish(&mut rng).unwrap();

        let header_len = Header::len_from_prefix(&pack.bytes).unwrap();
        let trailer_offset = u64::from_le_bytes(
            pack.bytes[pack.bytes.len() - 24..pack.bytes.len() - 16]
                .try_into()
                .unwrap(),
        ) as usize;
        let body = &pack.bytes[header_len..trailer_offset];
        assert_eq!(body.len(), 45 + 122);

        // The content object (W, not compressed) is the packed object of A.8: the last 122
        // bytes of its body. The vector is the file of format.md A.8.5.
        let a8 = unhex(include_str!("../../fuzz/vectors/a08_5_sealed_pack.hex").trim());
        // The header of A.8 has 62 bytes, and its trailer starts at 231.
        let a8_body = &a8[62..231];
        assert_eq!(a8_body.len(), 47 + 122);
        assert_eq!(body[45..], a8_body[47..]);

        // The chunk (R, not compressed): the nonce `01` x 24, then the ciphertext and the tag
        // of `hello` with the pack key `40 .. 5f` and the associated data (chunk ID, type ID 1).
        // Made with PyNaCl, not with this code.
        let chunk = unhex(
            "010101010101010101010101010101010101010101010101e5ae23aecdfa992c729909c302d4bc96fe93b6591e",
        );
        assert_eq!(body[..45], chunk[..]);
    }
}
