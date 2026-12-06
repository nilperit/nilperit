//! The structure of a pack (format.md 6.7): header, trailer and footer.
//!
//! This module has no encryption. It reads and writes the parts of a pack that are
//! plaintext, and checks them against the rules and limits of format.md. The only hash
//! here is the check value of a pack with the cipher suite `none` (format.md 6.7.3.4).
//! The object table is in [`crate::object_table`].

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::canonical::{self, CanonicalError};
use crate::envelope::EnvelopeError;

/// The magic bytes at the start of a pack (format.md 6.7.1).
pub const MAGIC: [u8; 8] = [0x89, 0x4e, 0x50, 0x4b, 0x0d, 0x0a, 0x1a, 0x0a];
/// The end magic: the last 8 bytes of a pack (format.md 6.7.4).
pub const END_MAGIC: [u8; 8] = *b"NPK-END\n";
/// The magic bytes and the header size: enough to learn the length of the header.
pub const HEADER_PREFIX_SIZE: usize = 12;
/// The size of the footer.
pub const FOOTER_SIZE: usize = 24;
/// The largest allowed header map, in bytes (format.md 6.7.6).
pub const MAX_HEADER_SIZE: u32 = 1 << 16;
/// The largest allowed sealed pack key, in bytes (format.md 6.7.6).
pub const MAX_SEAL_SIZE: u32 = 1 << 16;
/// The largest allowed trailer, in bytes (format.md 6.7.6).
pub const MAX_TRAILER_SIZE: u32 = 1 << 28;
/// The largest allowed packed size and the largest allowed unpacked size of one object, in
/// bytes (format.md 6.7.6). A reader needs memory for about twice this size to read one object.
pub const MAX_OBJECT_SIZE: u32 = 1 << 30;
/// The bytes that a packed object in a sealed pack adds to its compressed bytes: nonce and tag.
pub const PACKED_OBJECT_OVERHEAD: u32 = 40;
/// The size of the check value that ends the trailer of a pack with `none` (format.md 6.7.3.4).
pub const CHECK_VALUE_SIZE: usize = 32;
/// The format version that this code reads and writes (format.md 12.5).
pub const FORMAT_VERSION: u32 = 0;
/// The name of the AEAD algorithm in the store config. Step 1.2 of the roadmap replaces it with
/// the cipher suite. The pack header no longer has it.
pub const ENCRYPTION_XCHACHA20_POLY1305: &str = "xchacha20-poly1305";
/// The name of the cipher suite without encryption (format.md 3.3.1).
pub const CIPHER_SUITE_NONE: &str = "none";
/// The name of the sealed cipher suite (format.md 3.3.1).
pub const CIPHER_SUITE_SEALED: &str = "x-wing-draft-06+xchacha20-poly1305";
/// The name of the hash algorithm (format.md 6.7.1.2).
pub const HASH_BLAKE3: &str = "blake3";

const KEY_FORMAT_VERSION: u64 = 1;
const KEY_PACK_CLASS: u64 = 2;
const KEY_CIPHER_SUITE: u64 = 3;
const KEY_HASH: u64 = 4;

/// Why a pack, or a part of it, is not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackError {
    /// The input is shorter than the structure needs.
    Truncated,
    /// The magic bytes at the start are not correct.
    BadMagic,
    /// The end magic is not correct.
    BadEndMagic,
    /// A size is above a limit of format.md 6.7.6. The text names the limit.
    TooLarge(&'static str),
    /// A part that must be deterministic CBOR is not.
    NotCanonical(CanonicalError),
    /// The envelope of the object table is not valid.
    Envelope(EnvelopeError),
    /// The format version is higher than this code knows.
    NewerFormat(u32),
    /// The cipher suite name or the hash name is not known.
    UnknownAlgorithm,
    /// The schema version of the object table is not known.
    UnsupportedSchema(u32),
    /// A part has the wrong shape. The text says which part.
    Malformed(&'static str),
    /// The parts of the pack do not fit together. The text says how.
    Layout(&'static str),
}

impl From<CanonicalError> for PackError {
    fn from(e: CanonicalError) -> Self {
        Self::NotCanonical(e)
    }
}

impl From<EnvelopeError> for PackError {
    fn from(e: EnvelopeError) -> Self {
        Self::Envelope(e)
    }
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("pack is truncated"),
            Self::BadMagic => f.write_str("pack does not start with the magic bytes"),
            Self::BadEndMagic => f.write_str("pack does not end with the end magic"),
            Self::TooLarge(what) => write!(f, "{what} is above its limit"),
            Self::NotCanonical(e) => write!(f, "not deterministic CBOR: {e}"),
            Self::Envelope(e) => write!(f, "{e}"),
            Self::NewerFormat(v) => write!(f, "format version {v} is newer than this reader"),
            Self::UnknownAlgorithm => f.write_str("pack uses an algorithm that is not known"),
            Self::UnsupportedSchema(s) => write!(f, "schema version {s} is not supported"),
            Self::Malformed(what) => write!(f, "{what} is malformed"),
            Self::Layout(what) => write!(f, "pack layout is not valid: {what}"),
        }
    }
}

impl core::error::Error for PackError {}

/// The class of a pack (format.md 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackClass {
    /// A data pack: truth.
    Data,
    /// A metadata pack: caches.
    Metadata,
}

impl PackClass {
    const fn code(self) -> u8 {
        match self {
            Self::Data => 0,
            Self::Metadata => 1,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Data),
            1 => Some(Self::Metadata),
            _ => None,
        }
    }
}

/// The cipher suite of a pack (format.md 3.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherSuite {
    /// No encryption. The pack has no pack key, no nonce, no tag and no key class, and its
    /// trailer ends with a check value. A journal uses it.
    None,
    /// The objects are encrypted with XChaCha20-Poly1305, and the pack key is sealed with
    /// X-Wing. A vault and a medium use it.
    Sealed,
}

impl CipherSuite {
    /// The name in the pack header.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => CIPHER_SUITE_NONE,
            Self::Sealed => CIPHER_SUITE_SEALED,
        }
    }

    /// The cipher suite with this name, or `None` for a name that this code does not know.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            CIPHER_SUITE_NONE => Some(Self::None),
            CIPHER_SUITE_SEALED => Some(Self::Sealed),
            _ => None,
        }
    }
}

/// The header of a pack (format.md 6.7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// The format version of the store.
    pub format_version: u32,
    /// Data pack or metadata pack.
    pub class: PackClass,
    /// The cipher suite of the pack.
    pub cipher_suite: CipherSuite,
    /// The name of the hash algorithm.
    pub hash: String,
}

impl Header {
    /// A header for a pack that this code writes.
    pub fn new(class: PackClass, cipher_suite: CipherSuite) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            class,
            cipher_suite,
            hash: String::from(HASH_BLAKE3),
        }
    }

    /// The length of the whole header, from the first 12 bytes of a pack.
    ///
    /// A reader that fetches ranges reads 12 bytes first, then the rest of the
    /// header.
    pub fn len_from_prefix(prefix: &[u8]) -> Result<usize, PackError> {
        let prefix = prefix
            .get(..HEADER_PREFIX_SIZE)
            .ok_or(PackError::Truncated)?;
        let (magic, rest) = prefix
            .split_first_chunk::<8>()
            .ok_or(PackError::Truncated)?;
        if *magic != MAGIC {
            return Err(PackError::BadMagic);
        }
        let size = rest.first_chunk::<4>().ok_or(PackError::Truncated)?;
        let size = u32::from_le_bytes(*size);
        if size > MAX_HEADER_SIZE {
            return Err(PackError::TooLarge("header"));
        }
        // The size is at most 65536, so this cannot overflow.
        Ok(HEADER_PREFIX_SIZE + size as usize)
    }

    /// Encodes the whole header: the magic bytes, the size, and the map.
    pub fn encode(&self) -> Result<Vec<u8>, PackError> {
        let mut map = Vec::new();
        let mut e = minicbor::Encoder::new(&mut map);
        // Keys are in ascending order, which is the deterministic order.
        // Writing to a `Vec` cannot fail.
        e.map(4)
            .and_then(|e| e.u64(KEY_FORMAT_VERSION))
            .and_then(|e| e.u32(self.format_version))
            .and_then(|e| e.u64(KEY_PACK_CLASS))
            .and_then(|e| e.u8(self.class.code()))
            .and_then(|e| e.u64(KEY_CIPHER_SUITE))
            .and_then(|e| e.str(self.cipher_suite.name()))
            .and_then(|e| e.u64(KEY_HASH))
            .and_then(|e| e.str(&self.hash))
            .map_err(|_| PackError::Malformed("header"))?;

        let size = u32::try_from(map.len())
            .ok()
            .filter(|s| *s <= MAX_HEADER_SIZE)
            .ok_or(PackError::TooLarge("header"))?;
        let mut out = Vec::with_capacity(HEADER_PREFIX_SIZE + map.len());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&map);
        Ok(out)
    }

    /// Decodes a header. `bytes` starts at the start of the pack. Bytes after
    /// the header are ignored.
    ///
    /// Rejects a format version that is newer than this code (format.md 6.7.1.3)
    /// and a cipher suite or hash name that it does not know. Ignores unknown
    /// keys (format.md 4.5).
    pub fn decode(bytes: &[u8]) -> Result<Self, PackError> {
        let len = Self::len_from_prefix(bytes)?;
        let map = bytes
            .get(HEADER_PREFIX_SIZE..len)
            .ok_or(PackError::Truncated)?;
        canonical::check(map)?;

        let bad = |_| PackError::Malformed("header");
        let mut d = minicbor::Decoder::new(map);
        let entries = d
            .map()
            .map_err(bad)?
            .ok_or(PackError::Malformed("header"))?;
        let (mut version, mut class, mut suite, mut hash) = (None, None, None, None);
        for _ in 0..entries {
            match d.u64().map_err(bad)? {
                KEY_FORMAT_VERSION => version = Some(d.u32().map_err(bad)?),
                KEY_PACK_CLASS => {
                    let code = d.u8().map_err(bad)?;
                    class =
                        Some(PackClass::from_code(code).ok_or(PackError::Malformed("pack class"))?);
                }
                KEY_CIPHER_SUITE => suite = Some(String::from(d.str().map_err(bad)?)),
                KEY_HASH => hash = Some(String::from(d.str().map_err(bad)?)),
                _ => d.skip().map_err(bad)?,
            }
        }

        let format_version = version.ok_or(PackError::Malformed("header"))?;
        if format_version > FORMAT_VERSION {
            return Err(PackError::NewerFormat(format_version));
        }
        let suite = suite.ok_or(PackError::Malformed("header"))?;
        let hash = hash.ok_or(PackError::Malformed("header"))?;
        let cipher_suite = CipherSuite::from_name(&suite).ok_or(PackError::UnknownAlgorithm)?;
        if hash != HASH_BLAKE3 {
            return Err(PackError::UnknownAlgorithm);
        }
        Ok(Self {
            format_version,
            class: class.ok_or(PackError::Malformed("header"))?,
            cipher_suite,
            hash,
        })
    }
}

/// The footer of a pack: the last 24 bytes (format.md 6.7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Footer {
    /// The position of the first byte of the trailer, from the start of the file.
    pub trailer_offset: u64,
    /// The size of the trailer in bytes.
    pub trailer_size: u32,
    /// The format version of the vault.
    pub format_version: u32,
}

impl Footer {
    /// Encodes the footer.
    pub fn encode(&self) -> [u8; FOOTER_SIZE] {
        let mut out = [0u8; FOOTER_SIZE];
        out[0..8].copy_from_slice(&self.trailer_offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.trailer_size.to_le_bytes());
        out[12..16].copy_from_slice(&self.format_version.to_le_bytes());
        out[16..24].copy_from_slice(&END_MAGIC);
        out
    }

    /// Decodes the footer from the last 24 bytes of a pack.
    ///
    /// Rejects a wrong end magic, a trailer size above the limit, and a format
    /// version that is newer than this code.
    pub fn decode(bytes: &[u8; FOOTER_SIZE]) -> Result<Self, PackError> {
        if bytes[16..24] != END_MAGIC {
            return Err(PackError::BadEndMagic);
        }
        let footer = Self {
            trailer_offset: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            trailer_size: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            format_version: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        };
        if footer.trailer_size > MAX_TRAILER_SIZE {
            return Err(PackError::TooLarge("trailer"));
        }
        if footer.format_version > FORMAT_VERSION {
            return Err(PackError::NewerFormat(footer.format_version));
        }
        Ok(footer)
    }

    /// Checks the footer against the rest of the pack (format.md 6.7.4.1).
    ///
    /// `file_size` is the size of the whole pack file. `header` is the decoded
    /// header and `header_len` its length in bytes.
    pub fn check(
        &self,
        file_size: u64,
        header: &Header,
        header_len: usize,
    ) -> Result<(), PackError> {
        if self.format_version != header.format_version {
            return Err(PackError::Layout(
                "footer and header have different format versions",
            ));
        }
        let end = self
            .trailer_offset
            .checked_add(u64::from(self.trailer_size))
            .and_then(|n| n.checked_add(FOOTER_SIZE as u64));
        if end != Some(file_size) {
            return Err(PackError::Layout(
                "trailer does not end where the footer starts",
            ));
        }
        if self.trailer_offset < header_len as u64 {
            return Err(PackError::Layout("trailer starts inside the header"));
        }
        Ok(())
    }
}

/// The check value of a pack with the cipher suite `none` (format.md 6.7.3.4): the BLAKE3
/// hash of the bytes of the header followed by the plaintext bytes of the object table.
///
/// It finds damage. It does not find an attacker, because anyone can compute it.
pub fn check_value(header: &[u8], table: &[u8]) -> [u8; CHECK_VALUE_SIZE] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(header);
    hasher.update(table);
    *hasher.finalize().as_bytes()
}

/// The check value of a file that is not a pack (format.md 3.3.7.3 and 3.3.8): the BLAKE3 hash
/// of its bytes, in normal mode. A config file and a snapshot header file of a journal end with
/// it. It finds damage, and it does not find an attacker.
pub fn plain_check_value(bytes: &[u8]) -> [u8; CHECK_VALUE_SIZE] {
    *blake3::hash(bytes).as_bytes()
}

/// The trailer of a pack, split into its parts (format.md 6.7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trailer<'a> {
    /// The sealed pack key. The format treats it as opaque bytes. It is empty
    /// when the pack has no R objects, and in a pack with `none`.
    pub seal: &'a [u8],
    /// The object table. In a sealed pack it is a packed object: nonce, ciphertext, tag. In
    /// a pack with `none` it is the plaintext of the object table.
    pub table: &'a [u8],
    /// The check value of a pack with `none` (see [`check_value`]). It is empty in a sealed
    /// pack.
    pub check: &'a [u8],
}

impl<'a> Trailer<'a> {
    /// Splits the bytes of a trailer of a pack with this cipher suite.
    pub fn decode(bytes: &'a [u8], suite: CipherSuite) -> Result<Self, PackError> {
        match suite {
            CipherSuite::Sealed => Self::decode_sealed(bytes),
            CipherSuite::None => Self::decode_plain(bytes),
        }
    }

    fn decode_sealed(bytes: &'a [u8]) -> Result<Self, PackError> {
        let (size, rest) = bytes.split_first_chunk::<4>().ok_or(PackError::Truncated)?;
        let seal_size = u32::from_le_bytes(*size);
        if seal_size > MAX_SEAL_SIZE {
            return Err(PackError::TooLarge("seal"));
        }
        let seal_size = seal_size as usize;
        if rest.len() < seal_size {
            return Err(PackError::Truncated);
        }
        let (seal, table) = rest.split_at(seal_size);
        if table.len() < PACKED_OBJECT_OVERHEAD as usize {
            return Err(PackError::Malformed("object table"));
        }
        Ok(Self {
            seal,
            table,
            check: &[],
        })
    }

    fn decode_plain(bytes: &'a [u8]) -> Result<Self, PackError> {
        let split = bytes
            .len()
            .checked_sub(CHECK_VALUE_SIZE)
            .ok_or(PackError::Truncated)?;
        let (table, check) = bytes.split_at(split);
        // The shortest object table is an envelope: a map of 3 items, and the entries.
        if table.is_empty() {
            return Err(PackError::Malformed("object table"));
        }
        Ok(Self {
            seal: &[],
            table,
            check,
        })
    }

    /// Joins a seal and a packed object table into the bytes of the trailer of a sealed pack.
    pub fn encode_sealed(seal: &[u8], table: &[u8]) -> Result<Vec<u8>, PackError> {
        let seal_size = u32::try_from(seal.len())
            .ok()
            .filter(|s| *s <= MAX_SEAL_SIZE)
            .ok_or(PackError::TooLarge("seal"))?;
        let total = 4 + seal.len() + table.len();
        if u32::try_from(total).map_or(true, |t| t > MAX_TRAILER_SIZE) {
            return Err(PackError::TooLarge("trailer"));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&seal_size.to_le_bytes());
        out.extend_from_slice(seal);
        out.extend_from_slice(table);
        Ok(out)
    }

    /// Joins the plaintext of the object table and the check value into the bytes of the
    /// trailer of a pack with `none`.
    pub fn encode_plain(
        table: &[u8],
        check: &[u8; CHECK_VALUE_SIZE],
    ) -> Result<Vec<u8>, PackError> {
        let total = table.len() + CHECK_VALUE_SIZE;
        if u32::try_from(total).map_or(true, |t| t > MAX_TRAILER_SIZE) {
            return Err(PackError::TooLarge("trailer"));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(table);
        out.extend_from_slice(check);
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use alloc::vec;

    use super::*;

    // A sealed pack of 412 bytes. It has the objects of format.md A.8 and the header of the
    // cipher suite. Its object IDs are keyed hashes of the earlier design (the dedup key
    // `00 .. 1f`), so it is an interim vector until step 2 of the roadmap adopts A.8. Made with
    // other software.
    pub(crate) const PACK_HEX: &str = "894e504b0d0a1a0a32000000a401000200037822782d77696e672d64726166742d30362b7863686163686132302d706f6c79313330350466626c616b65330101010101010101010101010101010101010101010101014683820b6bdd17744f45bb9c2275d3d73057e39b980765020202020202020202020202020202020202020202020202c5e12b97bd9e2e7d093d49a7a9c7db234d82f2da194b7b55517ebcb80e3a652036e81578286e7506f30dcfb8a8ea38f7111dd372053a9b7c65a12982437fe67c87390691e4e97a85f48e30a866aa17f9bebfe753881f5c03d706534a1efb54a9fd9a04000000deadbeef030303030303030303030303030303030303030303030303641136128a959b741d53c008bbdf760f87c8ed6499d7ad62b8c483c0e134ba3c269eff66bb08c01ee9baf1a4a9608275c6a7e0e252b52c3bcdb28471056b637fca99bb999c6ff11fdd451bbaba53b9db719e0eb1f81e91603528d27060f14b5036b581881144c0fd989adddcc5eedb6f47d37397b3cd35618ea3128751e7000000000000009d000000000000004e504b2d454e440a";
    // The same objects in a pack with `none` (280 bytes). Interim as well.
    pub(crate) const PACK_NONE_HEX: &str = "894e504b0d0a1a0a13000000a40100020003646e6f6e650466626c616b6533cb48cdc9c90700a30002010102a40181582009c8888470572d682a266f04f412785427dddaa76b540dfaf6d228727e51830e0205035820ba57c82d8e9d4648188e4ef7eac18ec0c841bd7f817d115e1ed84bc0c05cb20e0401a30003010102a1018286582009c8888470572d682a266f04f412785427dddaa76b540dfaf6d228727e51830e01181f07676465666c61746505865820286259555c0bdd521d9b571868bdd3a2f0312c337ece16c43b8d78ffc246a12e0218261852646e6f6e6518524a02cde7b01f65be6946857975eed388524ee768e6e2789257bf740585869e94780000000000000088000000000000004e504b2d454e440a";

    pub(crate) fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    pub(crate) fn pack() -> Vec<u8> {
        unhex(PACK_HEX)
    }

    #[test]
    fn the_length_from_a_prefix_checks_every_part() {
        let mut prefix = [0u8; HEADER_PREFIX_SIZE];
        prefix[..8].copy_from_slice(&MAGIC);
        prefix[8..].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(
            Header::len_from_prefix(&prefix),
            Ok(HEADER_PREFIX_SIZE + 100)
        );
        // Bytes after the prefix are not looked at.
        let mut longer = prefix.to_vec();
        longer.extend_from_slice(&[0xff; 50]);
        assert_eq!(
            Header::len_from_prefix(&longer),
            Ok(HEADER_PREFIX_SIZE + 100)
        );
        for len in 0..HEADER_PREFIX_SIZE {
            assert_eq!(
                Header::len_from_prefix(&prefix[..len]),
                Err(PackError::Truncated)
            );
        }
        let mut bad_magic = prefix;
        bad_magic[0] ^= 1;
        assert_eq!(
            Header::len_from_prefix(&bad_magic),
            Err(PackError::BadMagic)
        );
        let mut too_large = prefix;
        too_large[8..].copy_from_slice(&(MAX_HEADER_SIZE + 1).to_le_bytes());
        assert_eq!(
            Header::len_from_prefix(&too_large),
            Err(PackError::TooLarge("header"))
        );
    }

    #[test]
    fn reads_the_vector_of_a_sealed_pack() {
        let pack = pack();
        assert_eq!(pack.len(), 412);

        let header = Header::decode(&pack).unwrap();
        let header_len = Header::len_from_prefix(&pack).unwrap();
        assert_eq!(header_len, 62);
        assert_eq!(header.format_version, 0);
        assert_eq!(header.class, PackClass::Data);
        assert_eq!(header.cipher_suite, CipherSuite::Sealed);
        assert_eq!(header.hash, "blake3");

        let footer = Footer::decode(pack[pack.len() - FOOTER_SIZE..].try_into().unwrap()).unwrap();
        assert_eq!(footer.trailer_offset, 231);
        assert_eq!(footer.trailer_size, 157);
        footer
            .check(pack.len() as u64, &header, header_len)
            .unwrap();

        let trailer = Trailer::decode(&pack[231..231 + 157], CipherSuite::Sealed).unwrap();
        assert_eq!(trailer.seal, [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(trailer.table.len(), 149);
        assert!(trailer.check.is_empty());
    }

    #[test]
    fn reads_the_vector_of_a_pack_with_none() {
        let pack = unhex(PACK_NONE_HEX);
        assert_eq!(pack.len(), 280);

        let header = Header::decode(&pack).unwrap();
        let header_len = Header::len_from_prefix(&pack).unwrap();
        assert_eq!(header_len, 31);
        assert_eq!(header.cipher_suite, CipherSuite::None);

        let footer = Footer::decode(pack[pack.len() - FOOTER_SIZE..].try_into().unwrap()).unwrap();
        assert_eq!((footer.trailer_offset, footer.trailer_size), (120, 136));
        footer
            .check(pack.len() as u64, &header, header_len)
            .unwrap();

        let trailer = Trailer::decode(&pack[120..120 + 136], CipherSuite::None).unwrap();
        assert!(trailer.seal.is_empty());
        assert_eq!(trailer.table.len(), 104);
        // The check value covers the header and the plaintext of the object table.
        assert_eq!(
            trailer.check,
            check_value(&pack[..header_len], trailer.table)
        );
    }

    #[test]
    fn writes_the_vector_parts() {
        let pack = pack();
        let header = Header::new(PackClass::Data, CipherSuite::Sealed);
        assert_eq!(header.encode().unwrap(), pack[..62]);

        let footer = Footer {
            trailer_offset: 231,
            trailer_size: 157,
            format_version: 0,
        };
        assert_eq!(footer.encode(), pack[pack.len() - FOOTER_SIZE..]);

        let trailer = Trailer::decode(&pack[231..388], CipherSuite::Sealed).unwrap();
        assert_eq!(
            Trailer::encode_sealed(trailer.seal, trailer.table).unwrap(),
            pack[231..388]
        );

        let none = unhex(PACK_NONE_HEX);
        assert_eq!(
            Header::new(PackClass::Data, CipherSuite::None)
                .encode()
                .unwrap(),
            none[..31]
        );
        let trailer = Trailer::decode(&none[120..256], CipherSuite::None).unwrap();
        let check: [u8; CHECK_VALUE_SIZE] = trailer.check.try_into().unwrap();
        assert_eq!(
            Trailer::encode_plain(trailer.table, &check).unwrap(),
            none[120..256]
        );
    }

    #[test]
    fn header_round_trip_for_each_cipher_suite() {
        for suite in [CipherSuite::None, CipherSuite::Sealed] {
            let header = Header::new(PackClass::Metadata, suite);
            let bytes = header.encode().unwrap();
            assert_eq!(Header::decode(&bytes).unwrap(), header);
        }
    }

    /// The bytes of a header with this map.
    fn header_bytes(map: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend((map.len() as u32).to_le_bytes());
        bytes.extend(map);
        bytes
    }

    #[test]
    fn header_ignores_unknown_keys_and_trailing_bytes() {
        // { 1: 0, 2: 0, 3: "none", 4: "blake3", 9: [1] }
        let mut map = vec![0xa5, 0x01, 0x00, 0x02, 0x00, 0x03, 0x64];
        map.extend(b"none");
        map.extend([0x04, 0x66]);
        map.extend(b"blake3");
        map.extend([0x09, 0x81, 0x01]);
        let mut bytes = header_bytes(&map);
        bytes.extend([0xff; 10]); // the body follows
        let header = Header::decode(&bytes).unwrap();
        assert_eq!(header.cipher_suite, CipherSuite::None);
    }

    #[test]
    fn header_rejections() {
        let good = Header::new(PackClass::Data, CipherSuite::None)
            .encode()
            .unwrap();

        let mut bad_magic = good.clone();
        bad_magic[0] = 0;
        assert_eq!(Header::decode(&bad_magic), Err(PackError::BadMagic));

        assert_eq!(Header::decode(&good[..11]), Err(PackError::Truncated));
        assert_eq!(
            Header::decode(&good[..good.len() - 1]),
            Err(PackError::Truncated)
        );

        let mut huge = good.clone();
        huge[8..12].copy_from_slice(&(MAX_HEADER_SIZE + 1).to_le_bytes());
        assert_eq!(Header::decode(&huge), Err(PackError::TooLarge("header")));

        let mut newer = Header::new(PackClass::Data, CipherSuite::None);
        newer.format_version = 1;
        assert_eq!(
            Header::decode(&newer.encode().unwrap()),
            Err(PackError::NewerFormat(1))
        );

        // A cipher suite that this code does not know, for example the AEAD name of the
        // earlier design. A reader rejects the whole pack and does not guess.
        let mut map = vec![0xa4, 0x01, 0x00, 0x02, 0x00, 0x03, 0x72];
        map.extend(b"xchacha20-poly1305");
        map.extend([0x04, 0x66]);
        map.extend(b"blake3");
        assert_eq!(
            Header::decode(&header_bytes(&map)),
            Err(PackError::UnknownAlgorithm)
        );

        let mut other_hash = vec![0xa4, 0x01, 0x00, 0x02, 0x00, 0x03, 0x64];
        other_hash.extend(b"none");
        other_hash.extend([0x04, 0x66]);
        other_hash.extend(b"sha256");
        assert_eq!(
            Header::decode(&header_bytes(&other_hash)),
            Err(PackError::UnknownAlgorithm)
        );

        // Pack class 2 does not exist.
        let mut map = vec![0xa4, 0x01, 0x00, 0x02, 0x02, 0x03, 0x64];
        map.extend(b"none");
        map.extend([0x04, 0x66]);
        map.extend(b"blake3");
        assert_eq!(
            Header::decode(&header_bytes(&map)),
            Err(PackError::Malformed("pack class"))
        );

        // A missing hash field.
        let mut map = vec![0xa3, 0x01, 0x00, 0x02, 0x00, 0x03, 0x64];
        map.extend(b"none");
        assert_eq!(
            Header::decode(&header_bytes(&map)),
            Err(PackError::Malformed("header"))
        );

        // Keys out of order are not deterministic CBOR.
        let map = vec![0xa2, 0x02, 0x00, 0x01, 0x00];
        assert!(matches!(
            Header::decode(&header_bytes(&map)),
            Err(PackError::NotCanonical(_))
        ));
    }

    #[test]
    fn footer_rejections() {
        let pack = pack();
        let header = Header::decode(&pack).unwrap();
        let good = Footer {
            trailer_offset: 231,
            trailer_size: 157,
            format_version: 0,
        };

        let mut bytes = good.encode();
        bytes[23] = 0;
        assert_eq!(Footer::decode(&bytes), Err(PackError::BadEndMagic));

        let big = Footer {
            trailer_size: MAX_TRAILER_SIZE + 1,
            ..good
        }
        .encode();
        assert_eq!(Footer::decode(&big), Err(PackError::TooLarge("trailer")));

        let newer = Footer {
            format_version: 1,
            ..good
        }
        .encode();
        assert_eq!(Footer::decode(&newer), Err(PackError::NewerFormat(1)));

        // Checks against the rest of the pack.
        assert!(good.check(412, &header, 62).is_ok());
        assert!(good.check(413, &header, 62).is_err());
        assert!(
            Footer {
                trailer_offset: 61,
                ..good
            }
            .check(61 + 157 + 24, &header, 62)
            .is_err()
        );
        let mut other_version = header.clone();
        other_version.format_version = 1;
        assert!(
            good.check(412, &other_version, 62).is_err(),
            "the format versions of header and footer must agree"
        );
        assert!(
            Footer {
                trailer_offset: u64::MAX,
                ..good
            }
            .check(412, &header, 62)
            .is_err(),
            "offset arithmetic must not overflow"
        );
    }

    #[test]
    fn trailer_rejections() {
        let sealed = CipherSuite::Sealed;
        let table = vec![0u8; 40];
        assert!(Trailer::decode(&[], sealed).is_err());
        assert_eq!(
            Trailer::decode(&[1, 0, 0], sealed),
            Err(PackError::Truncated)
        );

        // Seal size above the limit.
        let mut big = (MAX_SEAL_SIZE + 1).to_le_bytes().to_vec();
        big.extend(&table);
        assert_eq!(
            Trailer::decode(&big, sealed),
            Err(PackError::TooLarge("seal"))
        );

        // Seal size larger than the trailer.
        let mut short = 100u32.to_le_bytes().to_vec();
        short.extend(&table);
        assert_eq!(Trailer::decode(&short, sealed), Err(PackError::Truncated));

        // No room for a packed object table.
        let mut small = 0u32.to_le_bytes().to_vec();
        small.extend([0u8; 39]);
        assert_eq!(
            Trailer::decode(&small, sealed),
            Err(PackError::Malformed("object table"))
        );

        // An empty seal is valid.
        let ok = Trailer::encode_sealed(&[], &table).unwrap();
        assert_eq!(Trailer::decode(&ok, sealed).unwrap().seal, &[] as &[u8]);
        assert!(Trailer::encode_sealed(&vec![0u8; MAX_SEAL_SIZE as usize + 1], &table).is_err());
    }

    #[test]
    fn the_trailer_of_a_pack_with_none_is_the_table_and_the_check_value() {
        let none = CipherSuite::None;
        // Shorter than the check value.
        assert_eq!(Trailer::decode(&[0u8; 31], none), Err(PackError::Truncated));
        // Only a check value: no object table.
        assert_eq!(
            Trailer::decode(&[0u8; CHECK_VALUE_SIZE], none),
            Err(PackError::Malformed("object table"))
        );
        let check = [7u8; CHECK_VALUE_SIZE];
        let bytes = Trailer::encode_plain(&[1, 2, 3], &check).unwrap();
        assert_eq!(bytes.len(), 3 + CHECK_VALUE_SIZE);
        let trailer = Trailer::decode(&bytes, none).unwrap();
        assert_eq!(
            (trailer.table, trailer.check),
            (&[1u8, 2, 3][..], &check[..])
        );
        assert!(trailer.seal.is_empty());
    }

    #[test]
    fn the_check_value_depends_on_the_header_and_on_the_table() {
        let value = check_value(b"header", b"table");
        assert_ne!(value, check_value(b"headeR", b"table"));
        assert_ne!(value, check_value(b"header", b"tablE"));
        // The same bytes in one run give the same value as in two parts.
        assert_eq!(value, *blake3::hash(b"headertable").as_bytes());
    }
}
