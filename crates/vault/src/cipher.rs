//! The cipher that seals the objects of a pack (format.md 3.3.2, 3.3.3, 6.7).

use nilperit_crypto::{AeadKey, ReadPublicKey, WriterKey, encrypt, seal_pack_key};
use nilperit_format::pack::PACKED_OBJECT_OVERHEAD;
use nilperit_format::{CipherSuite, KeyClass, Trailer};
use nilperit_journal::{BuildError, PackCipher};
use rand_core::CryptoRng;

/// Seals the objects of a sealed pack with XChaCha20-Poly1305, and the pack key with X-Wing.
///
/// R objects get the pack key (a random key for this pack). W objects get the pack object key
/// of the writer key. The object table gets the pack table key. Use one cipher for one pack:
/// the pack key belongs to the pack.
pub struct SealedCipher {
    writer: WriterKey,
    read_public_key: ReadPublicKey,
    // The key of R objects. It exists after the first R object.
    pack_key: Option<AeadKey>,
}

impl SealedCipher {
    /// A cipher for one pack, with the writer key and the public part of the read key.
    pub fn new(writer: WriterKey, read_public_key: ReadPublicKey) -> Self {
        Self {
            writer,
            read_public_key,
            pack_key: None,
        }
    }
}

impl PackCipher for SealedCipher {
    fn suite(&self) -> CipherSuite {
        CipherSuite::Sealed
    }

    fn pack_object<R: CryptoRng>(
        &mut self,
        key_class: KeyClass,
        aad: &[u8; 36],
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, BuildError> {
        let key = match key_class {
            KeyClass::W => self.writer.pack_object_key(),
            KeyClass::R => {
                let pack_key = self.pack_key.get_or_insert_with(|| AeadKey::generate(rng));
                AeadKey::from_bytes(*pack_key.as_bytes())
            }
        };
        let packed = encrypt(&key, aad, bytes, rng)
            .map_err(|_| BuildError::Cipher("the encryption failed".into()))?;
        debug_assert_eq!(packed.len(), bytes.len() + PACKED_OBJECT_OVERHEAD as usize);
        Ok(packed)
    }

    fn seal<R: CryptoRng>(
        &mut self,
        header_hash: &[u8; 32],
        rng: &mut R,
    ) -> Result<Vec<u8>, BuildError> {
        match &self.pack_key {
            Some(pack_key) => seal_pack_key(&self.read_public_key, pack_key, header_hash, rng)
                .map_err(|e| BuildError::Cipher(format!("the seal failed: {e}"))),
            None => Ok(Vec::new()),
        }
    }

    fn trailer<R: CryptoRng>(
        &mut self,
        header: &[u8],
        seal: &[u8],
        table: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, BuildError> {
        let header_hash = *blake3::hash(header).as_bytes();
        let packed_table = encrypt(&self.writer.pack_table_key(), &header_hash, table, rng)
            .map_err(|_| BuildError::Cipher("the encryption failed".into()))?;
        Ok(Trailer::encode_sealed(seal, &packed_table)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::Credential;
    use crate::test_util::{TestRng, block_on, unhex};
    use nilperit_crypto::{Keys, RootSeed, WriterKey};
    use nilperit_format::object_type::{CHUNK, CONTENT_OBJECT, DELTA_ENTRY, ITEM_RECORD};
    use nilperit_format::{Compression, ObjectId, PackClass};
    use nilperit_journal::{BuiltPack, PackBuilder};
    use nilperit_reader::layout::pack_path;
    use nilperit_reader::{MemoryTarget, ObjectReadError, Pack};

    fn seed() -> RootSeed {
        RootSeed::from_bytes([7; 32])
    }

    fn builder(class: PackClass) -> PackBuilder<SealedCipher> {
        PackBuilder::with_cipher(Credential::from_seed(&seed()).cipher(), class)
    }

    /// Opens a built pack with the reader and returns what the reader needs.
    fn open(pack: &BuiltPack) -> (MemoryTarget, Pack, Keys) {
        let target = MemoryTarget::new();
        target.insert(&pack_path(&pack.name), pack.bytes.clone());
        let opened = block_on(Pack::open(
            &target,
            pack.name,
            Some(&Keys::from_seed(&seed())),
        ))
        .expect("the pack opens");
        (target, opened, Keys::from_seed(&seed()))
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
        let mut rng = TestRng::new(1);
        let mut builder = builder(PackClass::Data);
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
        assert_eq!(opened.header().cipher_suite, CipherSuite::Sealed);
        for ((object_type, bytes, _), id) in objects.iter().zip(&ids) {
            assert_eq!(
                &read(&target, &opened, &keys, id, *object_type).unwrap(),
                bytes
            );
        }
    }

    #[test]
    fn the_key_class_follows_the_type() {
        let mut rng = TestRng::new(2);
        let mut builder = builder(PackClass::Data);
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
    fn nothing_is_visible_in_a_sealed_pack() {
        let mut rng = TestRng::new(3);
        let mut builder = builder(PackClass::Data);
        builder
            .add(CHUNK, b"visible bytes?", false, &mut rng)
            .unwrap();
        builder
            .add(CONTENT_OBJECT, b"visible bytes?", false, &mut rng)
            .unwrap();
        let pack = builder.finish(&mut rng).unwrap();
        assert!(!pack.bytes.windows(14).any(|w| w == b"visible bytes?"));
    }

    #[test]
    fn compression_is_kept_only_when_it_is_smaller() {
        let mut rng = TestRng::new(5);
        let mut builder = builder(PackClass::Data);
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
        // The nonce and the tag add 40 bytes.
        assert_eq!(compression(&big), (Compression::None, 540, 500));
        assert_eq!(compression(&plain).0, Compression::None);
    }

    #[test]
    fn a_pack_with_only_w_objects_has_no_seal() {
        let mut rng = TestRng::new(6);
        let mut builder = builder(PackClass::Data);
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
        let mut rng = TestRng::new(7);
        let mut builder = builder(PackClass::Metadata);
        let id = builder.add(CHUNK, b"secret", false, &mut rng).unwrap();
        let pack = builder.finish(&mut rng).unwrap();
        let (target, opened, keys) = open(&pack);
        assert_eq!(opened.seal().len(), nilperit_crypto::seal::SEAL_SIZE);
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
        // A vault (no read key) cannot read it either.
        let vault_keys = Credential::from_seed(&seed()).reader_keys();
        assert!(matches!(
            read(&target, &opened, &vault_keys, &id, CHUNK),
            Err(ObjectReadError::NoReadKey)
        ));
    }

    #[test]
    fn a_pack_without_objects_is_valid() {
        let mut rng = TestRng::new(8);
        let builder = builder(PackClass::Data);
        assert!(builder.is_empty());
        let (_, opened, _) = open(&builder.finish(&mut rng).unwrap());
        assert!(opened.table().entries.is_empty());
    }

    #[test]
    fn the_same_objects_and_randomness_make_the_same_pack() {
        let build = |seed: u64| {
            let mut rng = TestRng::new(seed);
            let mut builder = builder(PackClass::Data);
            builder.add(CHUNK, b"a", true, &mut rng).unwrap();
            builder.add(CONTENT_OBJECT, b"b", false, &mut rng).unwrap();
            builder.finish(&mut rng).unwrap()
        };
        let (a, b) = (build(9), build(9));
        assert_eq!(a.bytes, b.bytes);
        assert_eq!(a.name, b.name);
        // Other randomness gives other nonces, so other bytes and another name.
        assert_ne!(build(10).bytes, a.bytes);
    }

    #[test]
    fn makes_the_body_of_the_appendix_pack() {
        // Format.md A.8, made with other software. The keys and the nonces are those of A.8.2.
        // The header, the seal and the table differ, because the vector has a placeholder seal
        // and compresses the chunk. The content object must be the same.
        let writer = WriterKey::from_bytes(std::array::from_fn(|i| 0x20 + i as u8));
        let cipher = SealedCipher::new(writer, seed().read_key().public_key());

        // The random bytes that the cipher asks for, in order: the pack key `40 .. 5f`, the
        // nonce of the chunk, the nonce of the content object.
        let mut script: Vec<u8> = (0x40..0x60).collect();
        script.extend([0x01; 24]);
        script.extend([0x02; 24]);
        let mut rng = TestRng::scripted(script);

        let content = unhex(
            "a30002010102a401815820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563102050358204a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac0401",
        );
        let mut builder = PackBuilder::with_cipher(cipher, PackClass::Data);
        // A.8 compresses the chunk, although the stream (7 bytes) is longer than `hello`
        // (5 bytes). The builder keeps a chunk uncompressed when DEFLATE does not make it
        // smaller (format.md 6.6.5), so here it stores 5 bytes.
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

        let header_len = nilperit_format::Header::len_from_prefix(&pack.bytes).unwrap();
        let trailer_offset = u64::from_le_bytes(
            pack.bytes[pack.bytes.len() - 24..pack.bytes.len() - 16]
                .try_into()
                .unwrap(),
        ) as usize;
        let body = &pack.bytes[header_len..trailer_offset];
        assert_eq!(body.len(), 45 + 122);

        // The content object (W, not compressed) is the packed object of A.8: the last 122
        // bytes of its body. The vector is the file of format.md A.8.5. The header of A.8 has
        // 62 bytes, and its trailer starts at 231.
        let a8 = unhex(include_str!("../../fuzz/vectors/a08_5_sealed_pack.hex"));
        let a8_body = &a8[62..231];
        assert_eq!(a8_body.len(), 47 + 122);
        assert_eq!(body[45..], a8_body[47..]);

        // The chunk (R, not compressed): the nonce `01` x 24, then the ciphertext and the tag
        // of `hello` with the pack key `40 .. 5f` and the associated data (chunk ID, type ID
        // 1). Made with PyNaCl, not with this code.
        let chunk = unhex(
            "010101010101010101010101010101010101010101010101e5ae23aecdfa992c729909c302d4bc96fe93b6591e",
        );
        assert_eq!(body[..45], chunk[..]);
    }
}
