//! The object table of a pack (format.md 6.3.1 and 6.7.3).
//!
//! The object table is an enveloped object with type ID 3 and schema version 1.
//! Its body has one field: key 1, an array of entries. Each entry is an array of
//! 7 items in a sealed pack, and of 6 items (without the key class) in a pack with the cipher
//! suite `none`. This module reads and writes the plaintext of the object table and
//! checks the rules of format.md 6.7.3.5. The encryption is not here.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::envelope::Envelope;
use crate::ids::{HASH_LEN, ObjectId};
use crate::object_type;
use crate::pack::{CipherSuite, MAX_OBJECT_SIZE, PACKED_OBJECT_OVERHEAD, PackError};

const KEY_ENTRIES: u64 = 1;
const ENTRY_ITEMS_SEALED: u64 = 7;
const ENTRY_ITEMS_PLAIN: u64 = 6;

/// The key class of an object (format.md 3.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyClass {
    /// Only the holder of the read key can open the object.
    R,
    /// The node and the owner can open the object.
    W,
}

impl KeyClass {
    /// The text in the object table.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R => "R",
            Self::W => "W",
        }
    }

    /// The key class that the format gives to an object type, or `None` for a type
    /// that is not an object in a pack.
    ///
    /// A chunk and an item record have class R (format.md 5.1.4, 5.4.3). A content
    /// object and a delta entry have class W (5.3.2, 5.5.7). A writer MUST NOT use
    /// another class: a chunk with class W would be readable by the node.
    pub const fn of_type(object_type: u32) -> Option<Self> {
        match object_type {
            object_type::CHUNK | object_type::ITEM_RECORD => Some(Self::R),
            object_type::CONTENT_OBJECT | object_type::DELTA_ENTRY => Some(Self::W),
            _ => None,
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "R" => Some(Self::R),
            "W" => Some(Self::W),
            _ => None,
        }
    }
}

/// The compression algorithm of an object (format.md 6.6.2).
///
/// A name that this code does not know is an error of the whole pack
/// (format.md 6.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    /// The bytes are not changed.
    None,
    /// One DEFLATE stream (RFC 1951).
    Deflate,
}

impl Compression {
    /// The name in the object table.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Deflate => "deflate",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "none" => Some(Self::None),
            "deflate" => Some(Self::Deflate),
            _ => None,
        }
    }
}

/// One entry of the object table (format.md 6.3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectTableEntry {
    /// The object ID.
    pub object_id: ObjectId,
    /// The type ID.
    pub object_type: u32,
    /// The key class. A pack with `none` has no key class.
    pub key_class: Option<KeyClass>,
    /// The position of the packed object, counted from the start of the pack file.
    pub offset: u64,
    /// The size of the packed object: in a sealed pack nonce, ciphertext and tag, and in a
    /// pack with `none` the compressed bytes.
    pub packed_size: u32,
    /// The compression algorithm.
    pub compression: Compression,
    /// The size of the stored bytes: the size before compression.
    pub unpacked_size: u32,
}

/// The object table of a pack.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ObjectTable {
    /// The entries, in the order of the body.
    pub entries: Vec<ObjectTableEntry>,
}

impl ObjectTable {
    /// The type ID of the object table.
    pub const TYPE_ID: u32 = object_type::OBJECT_TABLE;
    /// The schema version that this code writes.
    pub const SCHEMA: u32 = 1;

    /// Encodes the plaintext of the object table: the encoded envelope.
    ///
    /// The entries of a pack with `none` have no key class, and the entries of a sealed pack
    /// have one. An entry that does not fit the cipher suite is an error.
    pub fn encode(&self, suite: CipherSuite) -> Result<Vec<u8>, PackError> {
        let bad = |_| PackError::Malformed("object table");
        let mut body = Vec::with_capacity(self.entries.len() * 64 + 8);
        let mut e = minicbor::Encoder::new(&mut body);
        // Writing to a `Vec` cannot fail.
        e.map(1)
            .and_then(|e| e.u64(KEY_ENTRIES))
            .and_then(|e| e.array(self.entries.len() as u64))
            .map_err(bad)?;
        for entry in &self.entries {
            let items = match suite {
                CipherSuite::Sealed => ENTRY_ITEMS_SEALED,
                CipherSuite::None => ENTRY_ITEMS_PLAIN,
            };
            e.array(items)
                .and_then(|e| e.bytes(entry.object_id.as_bytes()))
                .and_then(|e| e.u32(entry.object_type))
                .map_err(bad)?;
            match (suite, entry.key_class) {
                (CipherSuite::Sealed, Some(class)) => {
                    e.str(class.as_str()).map_err(bad)?;
                }
                (CipherSuite::None, None) => {}
                _ => return Err(PackError::Malformed("key class")),
            }
            e.u64(entry.offset)
                .and_then(|e| e.u32(entry.packed_size))
                .and_then(|e| e.str(entry.compression.name()))
                .and_then(|e| e.u32(entry.unpacked_size))
                .map_err(bad)?;
        }
        Ok(Envelope::encode(Self::TYPE_ID, Self::SCHEMA, &body)?)
    }

    /// Decodes the plaintext of an object table of a pack with this cipher suite.
    ///
    /// This checks the shape of each entry. It does not check how the entries
    /// fit into a pack: use [`ObjectTable::validate`] for that.
    pub fn decode(stored: &[u8], suite: CipherSuite) -> Result<Self, PackError> {
        let envelope = Envelope::decode(stored)?;
        if envelope.object_type != Self::TYPE_ID {
            return Err(PackError::Malformed("object table type"));
        }
        if envelope.schema != Self::SCHEMA {
            return Err(PackError::UnsupportedSchema(envelope.schema));
        }
        let raw = envelope
            .fields()?
            .into_iter()
            .find_map(|(key, raw)| (key == KEY_ENTRIES).then_some(raw))
            .ok_or(PackError::Malformed("object table entries"))?;

        let bad = |_| PackError::Malformed("object table entry");
        let mut d = minicbor::Decoder::new(raw);
        let count = d
            .array()
            .map_err(bad)?
            .ok_or(PackError::Malformed("object table entries"))?;
        // The input is deterministic CBOR, so every entry uses at least one byte.
        let mut entries = Vec::with_capacity(usize::try_from(count).unwrap_or(0).min(raw.len()));
        for _ in 0..count {
            let items = match suite {
                CipherSuite::Sealed => ENTRY_ITEMS_SEALED,
                CipherSuite::None => ENTRY_ITEMS_PLAIN,
            };
            if d.array().map_err(bad)? != Some(items) {
                return Err(PackError::Malformed("object table entry"));
            }
            let id: [u8; HASH_LEN] = d
                .bytes()
                .map_err(bad)?
                .try_into()
                .map_err(|_| PackError::Malformed("object table entry"))?;
            let object_type = d.u32().map_err(bad)?;
            let key_class = match suite {
                CipherSuite::Sealed => Some(
                    KeyClass::from_str(d.str().map_err(bad)?)
                        .ok_or(PackError::Malformed("key class"))?,
                ),
                CipherSuite::None => None,
            };
            let offset = d.u64().map_err(bad)?;
            let packed_size = d.u32().map_err(bad)?;
            let compression =
                Compression::from_name(d.str().map_err(bad)?).ok_or(PackError::UnknownAlgorithm)?;
            let unpacked_size = d.u32().map_err(bad)?;
            entries.push(ObjectTableEntry {
                object_id: ObjectId::from_bytes(id),
                object_type,
                key_class,
                offset,
                packed_size,
                compression,
                unpacked_size,
            });
        }
        Ok(Self { entries })
    }

    /// Checks how the entries fit into a pack (format.md 6.7.3.1 and 6.7.3.5).
    ///
    /// `header_len` is the length of the header, `trailer_offset` the position of
    /// the trailer, and `seal_size` the size of the sealed pack key. `suite` is the cipher
    /// suite of the pack: only a sealed pack has a key class and a nonce and a tag.
    pub fn validate(
        &self,
        header_len: usize,
        trailer_offset: u64,
        seal_size: usize,
        suite: CipherSuite,
    ) -> Result<(), PackError> {
        let mut position = header_len as u64;
        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            // First of all: nothing else is worth a check when a size is a claim of 4 GiB.
            if entry.packed_size > MAX_OBJECT_SIZE || entry.unpacked_size > MAX_OBJECT_SIZE {
                return Err(PackError::TooLarge("an object"));
            }
            if entry.offset != position {
                return Err(PackError::Layout(
                    "packed objects are not in order without gaps",
                ));
            }
            match (suite, entry.key_class) {
                (CipherSuite::Sealed, Some(class)) => {
                    if entry.packed_size < PACKED_OBJECT_OVERHEAD {
                        return Err(PackError::Layout(
                            "packed object is smaller than nonce and tag",
                        ));
                    }
                    if class == KeyClass::R && seal_size == 0 {
                        return Err(PackError::Layout(
                            "R object in a pack without a sealed pack key",
                        ));
                    }
                }
                (CipherSuite::None, None) => {
                    if seal_size != 0 {
                        return Err(PackError::Layout(
                            "a pack with `none` has a sealed pack key",
                        ));
                    }
                }
                _ => return Err(PackError::Malformed("key class")),
            }
            if !seen.insert(entry.object_id) {
                return Err(PackError::Layout("object ID occurs more than once"));
            }
            position = position
                .checked_add(u64::from(entry.packed_size))
                .ok_or(PackError::Layout("packed objects are too large"))?;
        }
        if position != trailer_offset {
            return Err(PackError::Layout(
                "last packed object does not end at the trailer",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;
    use crate::pack::tests::{PACK_HEX, PACK_NONE_HEX, unhex};

    // The plaintext of the object table of the sealed pack of A.8 (109 bytes).
    const TABLE_HEX: &str = "a30003010102a10182875820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc985631016152183e182f676465666c61746505875820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1026157186d187a646e6f6e651852";
    // The plaintext of the object table of the pack of A.12 (104 bytes, entries of 6 items).
    const TABLE_NONE_HEX: &str = "a30003010102a10182865820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563101181f07676465666c61746505865820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed10218261852646e6f6e651852";

    const SEALED: CipherSuite = CipherSuite::Sealed;
    const NONE: CipherSuite = CipherSuite::None;

    fn id(byte: u8) -> ObjectId {
        ObjectId::from_bytes([byte; 32])
    }

    fn entry(byte: u8, offset: u64, packed: u32) -> ObjectTableEntry {
        ObjectTableEntry {
            object_id: id(byte),
            object_type: 1,
            key_class: Some(KeyClass::W),
            offset,
            packed_size: packed,
            compression: Compression::None,
            unpacked_size: packed.saturating_sub(40),
        }
    }

    #[test]
    fn the_key_class_of_each_object_type() {
        assert_eq!(KeyClass::of_type(object_type::CHUNK), Some(KeyClass::R));
        assert_eq!(
            KeyClass::of_type(object_type::ITEM_RECORD),
            Some(KeyClass::R)
        );
        assert_eq!(
            KeyClass::of_type(object_type::CONTENT_OBJECT),
            Some(KeyClass::W)
        );
        assert_eq!(
            KeyClass::of_type(object_type::DELTA_ENTRY),
            Some(KeyClass::W)
        );
        // The object table and the snapshot header are not objects in a pack.
        assert_eq!(KeyClass::of_type(object_type::OBJECT_TABLE), None);
        assert_eq!(KeyClass::of_type(object_type::SNAPSHOT_HEADER), None);
        assert_eq!(KeyClass::of_type(0), None);
        assert_eq!(KeyClass::of_type(99), None);
    }

    #[test]
    fn reads_and_writes_the_vector_of_a_sealed_pack() {
        let plain = unhex(TABLE_HEX);
        assert_eq!(plain.len(), 109);
        let table = ObjectTable::decode(&plain, SEALED).unwrap();
        assert_eq!(table.entries.len(), 2);

        let chunk = &table.entries[0];
        assert_eq!(chunk.object_type, 1);
        assert_eq!(chunk.key_class, Some(KeyClass::R));
        assert_eq!(
            (chunk.offset, chunk.packed_size, chunk.unpacked_size),
            (62, 47, 5)
        );
        assert_eq!(chunk.compression, Compression::Deflate);
        assert_eq!(
            chunk.object_id.to_string(),
            "eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc985631"
        );

        let content = &table.entries[1];
        assert_eq!(content.object_type, 2);
        assert_eq!(content.key_class, Some(KeyClass::W));
        assert_eq!(
            (content.offset, content.packed_size, content.unpacked_size),
            (109, 122, 82)
        );
        assert_eq!(content.compression, Compression::None);

        // Deterministic: the same table gives the same bytes.
        assert_eq!(table.encode(SEALED).unwrap(), plain);

        // The table fits into the pack of the vector: header 62, trailer at 231, seal of 4 bytes.
        table.validate(62, 231, 4, SEALED).unwrap();
        assert_eq!(unhex(PACK_HEX.trim()).len(), 412);
    }

    #[test]
    fn reads_and_writes_the_table_of_a_pack_with_none() {
        let plain = unhex(TABLE_NONE_HEX);
        let table = ObjectTable::decode(&plain, NONE).unwrap();
        assert_eq!(table.entries.len(), 2);
        assert!(table.entries.iter().all(|entry| entry.key_class.is_none()));
        assert_eq!(
            (table.entries[0].offset, table.entries[0].packed_size),
            (31, 7)
        );
        assert_eq!(
            (table.entries[1].offset, table.entries[1].packed_size),
            (38, 82)
        );
        assert_eq!(table.encode(NONE).unwrap(), plain);
        // The pack of the vector: header 31, trailer at 120, no seal. A packed object can be
        // smaller than 40 bytes, because it has no nonce and no tag.
        table.validate(31, 120, 0, NONE).unwrap();
        assert_eq!(unhex(PACK_NONE_HEX.trim()).len(), 280);
    }

    #[test]
    fn an_entry_must_fit_the_cipher_suite() {
        let sealed = ObjectTable {
            entries: vec![entry(1, 100, 50)],
        };
        let mut plain = sealed.clone();
        plain.entries[0].key_class = None;
        // A key class in a pack with `none`, and no key class in a sealed pack.
        assert!(sealed.encode(NONE).is_err());
        assert!(plain.encode(SEALED).is_err());
        assert!(sealed.validate(100, 150, 0, NONE).is_err());
        assert!(plain.validate(100, 150, 0, SEALED).is_err());
        assert!(plain.validate(100, 150, 0, NONE).is_ok());
        // A pack with `none` has no seal.
        assert!(plain.validate(100, 150, 4, NONE).is_err());
        // The two shapes cannot be read as each other.
        assert!(ObjectTable::decode(&sealed.encode(SEALED).unwrap(), NONE).is_err());
        assert!(ObjectTable::decode(&plain.encode(NONE).unwrap(), SEALED).is_err());
    }

    #[test]
    fn round_trip_with_large_values() {
        let table = ObjectTable {
            entries: vec![ObjectTableEntry {
                object_id: id(9),
                object_type: u32::MAX,
                key_class: Some(KeyClass::R),
                offset: u64::MAX,
                packed_size: u32::MAX,
                compression: Compression::Deflate,
                unpacked_size: u32::MAX,
            }],
        };
        assert_eq!(
            ObjectTable::decode(&table.encode(SEALED).unwrap(), SEALED).unwrap(),
            table
        );
        let empty = ObjectTable::default();
        assert_eq!(
            ObjectTable::decode(&empty.encode(SEALED).unwrap(), SEALED).unwrap(),
            empty
        );
    }

    #[test]
    fn decode_rejects_an_unknown_compression_name() {
        // One valid entry, but with the compression name "zstd".
        let mut body = vec![0xa1, 0x01, 0x81, 0x87, 0x58, 0x20];
        body.extend([7u8; 32]);
        body.extend([
            0x01, 0x61, b'R', 0x00, 0x18, 0x28, 0x64, b'z', b's', b't', b'd', 0x00,
        ]);
        let stored = Envelope::encode(3, 1, &body).unwrap();
        assert_eq!(
            ObjectTable::decode(&stored, SEALED),
            Err(PackError::UnknownAlgorithm)
        );
    }

    #[test]
    fn decode_rejects_wrong_shapes() {
        // Another object type.
        let other = Envelope::encode(2, 1, &[0xa0]).unwrap();
        assert_eq!(
            ObjectTable::decode(&other, SEALED),
            Err(PackError::Malformed("object table type"))
        );
        // Unknown schema version.
        let schema2 = Envelope::encode(3, 2, &[0xa1, 0x01, 0x80]).unwrap();
        assert_eq!(
            ObjectTable::decode(&schema2, SEALED),
            Err(PackError::UnsupportedSchema(2))
        );
        // No entries field.
        let none = Envelope::encode(3, 1, &[0xa0]).unwrap();
        assert_eq!(
            ObjectTable::decode(&none, SEALED),
            Err(PackError::Malformed("object table entries"))
        );
        // An entry with 6 items.
        let six = Envelope::encode(
            3,
            1,
            &[0xa1, 0x01, 0x81, 0x86, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        )
        .unwrap();
        assert_eq!(
            ObjectTable::decode(&six, SEALED),
            Err(PackError::Malformed("object table entry"))
        );

        // Entries that are wrong in one place each.
        let mut good = vec![0xa1, 0x01, 0x81, 0x87, 0x58, 0x20];
        good.extend([7u8; 32]);
        let tail = |key_class: &[u8], rest: &[u8]| {
            let mut v = good.clone();
            v.extend([0x01]); // type
            v.extend(key_class);
            v.extend(rest);
            Envelope::encode(3, 1, &v).unwrap()
        };
        // Valid reference entry: R, offset 0, packed 40, "none", unpacked 0.
        let valid = tail(
            &[0x61, b'R'],
            &[0x00, 0x18, 0x28, 0x64, b'n', b'o', b'n', b'e', 0x00],
        );
        assert!(ObjectTable::decode(&valid, SEALED).is_ok());
        // Key class "X".
        let bad_class = tail(
            &[0x61, b'X'],
            &[0x00, 0x18, 0x28, 0x64, b'n', b'o', b'n', b'e', 0x00],
        );
        assert_eq!(
            ObjectTable::decode(&bad_class, SEALED),
            Err(PackError::Malformed("key class"))
        );
        // Packed size that does not fit in 32 bits.
        let big = tail(
            &[0x61, b'R'],
            &[
                0x00, 0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x64, b'n', b'o', b'n',
                b'e', 0x00,
            ],
        );
        assert_eq!(
            ObjectTable::decode(&big, SEALED),
            Err(PackError::Malformed("object table entry"))
        );
        // Object ID with 31 bytes.
        let mut short = vec![0xa1, 0x01, 0x81, 0x87, 0x58, 0x1f];
        short.extend([7u8; 31]);
        short.extend([
            0x01, 0x61, b'R', 0x00, 0x18, 0x28, 0x64, b'n', b'o', b'n', b'e', 0x00,
        ]);
        assert_eq!(
            ObjectTable::decode(&Envelope::encode(3, 1, &short).unwrap(), SEALED),
            Err(PackError::Malformed("object table entry"))
        );
    }

    #[test]
    fn validate_accepts_a_good_layout_and_rejects_bad_ones() {
        let good = ObjectTable {
            entries: vec![entry(1, 100, 50), entry(2, 150, 60)],
        };
        assert!(good.validate(100, 210, 0, SEALED).is_ok());
        // The body of an empty pack is empty.
        assert!(ObjectTable::default().validate(100, 100, 0, SEALED).is_ok());
        assert!(
            ObjectTable::default()
                .validate(100, 101, 0, SEALED)
                .is_err()
        );

        // A gap, an overlap and a wrong start.
        let gap = ObjectTable {
            entries: vec![entry(1, 100, 50), entry(2, 151, 60)],
        };
        assert!(gap.validate(100, 211, 0, SEALED).is_err());
        let overlap = ObjectTable {
            entries: vec![entry(1, 100, 50), entry(2, 149, 60)],
        };
        assert!(overlap.validate(100, 209, 0, SEALED).is_err());
        let late = ObjectTable {
            entries: vec![entry(1, 101, 50)],
        };
        assert!(late.validate(100, 151, 0, SEALED).is_err());
        // The last object must end at the trailer.
        assert!(good.validate(100, 209, 0, SEALED).is_err());
        assert!(good.validate(100, 211, 0, SEALED).is_err());
        // Too small for nonce and tag.
        let tiny = ObjectTable {
            entries: vec![entry(1, 100, 39)],
        };
        assert!(tiny.validate(100, 139, 0, SEALED).is_err());
        // The same object ID twice.
        let dup = ObjectTable {
            entries: vec![entry(1, 100, 50), entry(1, 150, 60)],
        };
        assert!(dup.validate(100, 210, 0, SEALED).is_err());
        // An R object needs a sealed pack key.
        let mut r = entry(1, 100, 50);
        r.key_class = Some(KeyClass::R);
        let table = ObjectTable { entries: vec![r] };
        assert!(table.validate(100, 150, 0, SEALED).is_err());
        assert!(table.validate(100, 150, 4, SEALED).is_ok());
        // Offsets cannot overflow.
        let mut huge = entry(1, u64::MAX - 10, 50);
        huge.offset = u64::MAX - 10;
        let overflow = ObjectTable {
            entries: vec![huge],
        };
        assert!(overflow.validate(usize::MAX, u64::MAX, 0, SEALED).is_err());
    }

    #[test]
    fn validate_rejects_an_object_above_the_size_limit() {
        // The sizes are claims: no memory is needed to check them.
        let limit = MAX_OBJECT_SIZE;
        let at_limit = ObjectTable {
            entries: vec![ObjectTableEntry {
                unpacked_size: limit,
                ..entry(1, 100, limit)
            }],
        };
        assert!(
            at_limit
                .validate(100, 100 + u64::from(limit), 0, SEALED)
                .is_ok()
        );

        let packed_too_large = ObjectTable {
            entries: vec![entry(1, 100, limit + 1)],
        };
        assert!(matches!(
            packed_too_large.validate(100, 101 + u64::from(limit), 0, SEALED),
            Err(PackError::TooLarge(_))
        ));
        let unpacked_too_large = ObjectTable {
            entries: vec![ObjectTableEntry {
                unpacked_size: limit + 1,
                ..entry(1, 100, 50)
            }],
        };
        assert!(matches!(
            unpacked_too_large.validate(100, 150, 0, SEALED),
            Err(PackError::TooLarge(_))
        ));
        // The claim of the largest number that the field holds.
        let claimed = ObjectTable {
            entries: vec![ObjectTableEntry {
                unpacked_size: u32::MAX,
                ..entry(1, 100, 50)
            }],
        };
        assert!(matches!(
            claimed.validate(100, 150, 0, SEALED),
            Err(PackError::TooLarge(_))
        ));
        // A second object cannot hide behind a good first one.
        let second = ObjectTable {
            entries: vec![
                entry(1, 100, 50),
                ObjectTableEntry {
                    unpacked_size: limit + 1,
                    ..entry(2, 150, 60)
                },
            ],
        };
        assert!(second.validate(100, 210, 0, SEALED).is_err());
    }
}
