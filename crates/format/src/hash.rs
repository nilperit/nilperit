//! The hashes of the format (format.md 3.2.5, 3.2.6, 4.7, 5.3.1, 5.4.5.1, 5.6.5).
//!
//! Each kind of hash is a hash domain: BLAKE3 `derive_key` with the context string of the
//! domain, and the input of the hash as the key material. There is no secret key, so anyone
//! can compute the hashes, and a hash of one domain never equals a hash of another (ADR 0015,
//! ADR 0021). Nothing here implements a primitive: it only composes `blake3` calls.

use core::fmt;

/// Size of every hash in this module, in bytes.
pub const HASH_LEN: usize = 32;
/// Size of a source ID, in bytes.
pub const SOURCE_ID_LEN: usize = 16;

/// One kind of hash (format.md 3.2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashDomain {
    /// Object IDs.
    ObjectId,
    /// Item keys.
    ItemKey,
    /// Content hashes.
    ContentHash,
    /// Source IDs.
    SourceId,
}

impl HashDomain {
    /// The BLAKE3 `derive_key` context string of the domain.
    ///
    /// These strings are part of the format. Changing one changes every hash of the domain.
    /// The form `application date purpose` follows the BLAKE3 convention for context
    /// strings. The date has no meaning of its own: it is not a version and not a build date.
    /// Uniqueness is the only requirement (format.md 3.2.8).
    pub const fn context(self) -> &'static str {
        match self {
            Self::ObjectId => "nilperit 2026-12-06 object-id",
            Self::ItemKey => "nilperit 2026-12-06 item-key",
            Self::ContentHash => "nilperit 2026-12-06 content-hash",
            Self::SourceId => "nilperit 2026-12-06 source-id",
        }
    }

    fn hasher(self) -> blake3::Hasher {
        blake3::Hasher::new_derive_key(self.context())
    }
}

/// An input is larger than a size field of the format can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizeError;

impl fmt::Display for SizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("input is larger than 4 GiB minus 1 byte")
    }
}

impl core::error::Error for SizeError {}

/// The object ID (format.md 4.7).
///
/// The hash input is `type_id` as 4 bytes (little-endian), then `stored`. `stored` is the
/// encoded envelope, or for a chunk the plaintext before compression. Never pass a re-encoding
/// of a decoded object.
pub fn object_id(type_id: u32, stored: &[u8]) -> [u8; HASH_LEN] {
    let mut hasher = HashDomain::ObjectId.hasher();
    hasher.update(&type_id.to_le_bytes());
    hasher.update(stored);
    hasher.finalize().into()
}

/// The item key (format.md 5.6.5).
///
/// The hash input is the 4-byte little-endian size of `source_id`, `source_id`, the 4-byte
/// little-endian size of `native_id`, `native_id`.
pub fn item_key(source_id: &[u8], native_id: &[u8]) -> Result<[u8; HASH_LEN], SizeError> {
    let source_size = u32::try_from(source_id.len()).map_err(|_| SizeError)?;
    let native_size = u32::try_from(native_id.len()).map_err(|_| SizeError)?;
    let mut hasher = HashDomain::ItemKey.hasher();
    hasher.update(&source_size.to_le_bytes());
    hasher.update(source_id);
    hasher.update(&native_size.to_le_bytes());
    hasher.update(native_id);
    Ok(hasher.finalize().into())
}

/// The source ID (format.md 5.4.5.1): the first 16 bytes of the hash of the name in the source
/// ID domain. `name` is the UTF-8 bytes of the name of the source. The caller makes sure that
/// the name has at least 1 byte.
pub fn source_id(name: &[u8]) -> [u8; SOURCE_ID_LEN] {
    let mut hasher = HashDomain::SourceId.hasher();
    hasher.update(name);
    let hash: [u8; HASH_LEN] = hasher.finalize().into();
    let mut id = [0u8; SOURCE_ID_LEN];
    // The hash has 32 bytes, so the first 16 bytes are always there.
    #[allow(clippy::indexing_slicing)]
    id.copy_from_slice(&hash[..SOURCE_ID_LEN]);
    id
}

/// Streaming content hash (format.md 5.3.1). Feed it the full plaintext.
pub struct ContentHasher(blake3::Hasher);

impl ContentHasher {
    /// Starts a content hash.
    pub fn new() -> Self {
        Self(HashDomain::ContentHash.hasher())
    }

    /// Adds plaintext.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// The hash of all plaintext so far.
    pub fn finalize(&self) -> [u8; HASH_LEN] {
        self.0.finalize().into()
    }
}

impl Default for ContentHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ContentHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContentHasher(..)")
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::string::String;

    use super::*;

    // The vectors of format.md A.2 to A.5. Other software than this crate made them: a Python
    // script with the `blake3` package (`derive_key_context`).
    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write;
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    }

    fn domain_hash(domain: HashDomain, input: &[u8]) -> String {
        let mut hasher = domain.hasher();
        hasher.update(input);
        hex(hasher.finalize().as_bytes())
    }

    #[test]
    fn a2_the_hash_of_the_empty_input_and_of_hello_in_each_domain() {
        let rows: [(HashDomain, &[u8], &str); 8] = [
            (
                HashDomain::ObjectId,
                b"",
                "1e0c8fa86883419cd9a5dfb9673fc07ec154ee7b7b5a151accfa678b92b384e0",
            ),
            (
                HashDomain::ObjectId,
                b"hello",
                "8cc0a6e0d898534a7dc890b80dbb4b8d000e6c2e861275e3b9237815f1314081",
            ),
            (
                HashDomain::ItemKey,
                b"",
                "a0b829311d1fc377aa7232d8dda711e33f835b40fd6d22bccc9e49f658d2cf5f",
            ),
            (
                HashDomain::ItemKey,
                b"hello",
                "0d9c9d08ed9cc16456ccf32385c5b519fa930d68122026241055fd818908d01e",
            ),
            (
                HashDomain::ContentHash,
                b"",
                "9dcfd40b002f493b5312b8f44bc2ed6665a681973a89832abc42598856070767",
            ),
            (
                HashDomain::ContentHash,
                b"hello",
                "4a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac",
            ),
            (
                HashDomain::SourceId,
                b"",
                "78d6d33f579173d83aa5abbc8944bc4ffed7252733499b87ed1b36870b1c9b42",
            ),
            (
                HashDomain::SourceId,
                b"hello",
                "26aa93dfbc4e1a0b6ff38d1ca5b2d4180f30eea5f34798c6b5fea2e869f32fab",
            ),
        ];
        for (domain, input, expected) in rows {
            assert_eq!(domain_hash(domain, input), expected, "{domain:?}");
        }
    }

    // A.3: the object IDs of an envelope.
    const ENVELOPE: &[u8] = &[0xa3, 0x00, 0x05, 0x01, 0x01, 0x02, 0xa0];

    #[test]
    fn a3_object_ids() {
        assert_eq!(
            hex(&object_id(5, ENVELOPE)),
            "da54ddc3cacee23b33274666f7e17ba9ffc6a91e440c46978073c85ec2fa0a88"
        );
        assert_eq!(
            hex(&object_id(1, ENVELOPE)),
            "1a7bafcc03fface7494808ce1413807557be29f302fdaac3800509e4f17496bb"
        );
        assert_eq!(
            hex(&object_id(1, &[])),
            "bc069a2b7f709b7e68e23eac0e21f00c6db625b0f49dccafd486b0b8f48e971e"
        );
        // The type ID changes the object ID for the same bytes.
        assert_ne!(object_id(1, ENVELOPE), object_id(2, ENVELOPE));
    }

    #[test]
    fn a4_item_keys_and_source_ids() {
        assert_eq!(
            hex(&item_key(b"ab", b"c").unwrap()),
            "9ceb898106217fd4e5170df78572c914ee21b7323e479f42769122a2ee8f8077"
        );
        assert_eq!(
            hex(&item_key(b"a", b"bc").unwrap()),
            "b69fcdb732319ef2462f90df8b2b8896a161c3167a7e879004cf0bf06f1e2a2f"
        );
        assert_eq!(
            hex(&item_key(b"gmail", b"msg-1").unwrap()),
            "ab51bbb13e7cd99d889acb3c5cb7b5bdf14b9d15dc2e65916f948d4ae8fa6402"
        );
        // Moving a byte from one part to the other changes the item key.
        assert_ne!(item_key(b"ab", b"c"), item_key(b"a", b"bc"));
        for (name, expected) in [
            (&b"photos"[..], "f7a30ed6bcc5090cc87742e93cba1db9"),
            (b"/home/user/Pictures", "69cb67ae9d1a56a8e7c913b5b8a07c92"),
            (b"a", "8f640346e4c0debe430b5a13147d3da0"),
        ] {
            assert_eq!(hex(&source_id(name)), expected);
        }
    }

    #[test]
    fn a5_the_content_hash_in_parts_and_in_one() {
        let mut hasher = ContentHasher::new();
        hasher.update(b"he");
        hasher.update(b"llo");
        assert_eq!(
            hex(&hasher.finalize()),
            "4a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac"
        );
        // The same input in another domain gives another hash.
        assert_ne!(hasher.finalize(), object_id(0, b"hello"));
    }

    #[test]
    fn the_four_domains_never_give_equal_hashes() {
        let all = [
            HashDomain::ObjectId,
            HashDomain::ItemKey,
            HashDomain::ContentHash,
            HashDomain::SourceId,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in all.iter().skip(i + 1) {
                assert_ne!(domain_hash(*a, b"x"), domain_hash(*b, b"x"));
                assert_ne!(a.context(), b.context());
            }
        }
    }
}
