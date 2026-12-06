# NilPerit Store Format

Status: **Draft**. This specification is not stable. It will change without notice until format version 1. Do not keep real data in a store of a draft version.

For an informal explanation with diagrams, see [overview.md](overview.md). That document is not normative.

A store is a journal, a vault, or a medium (ADR 0020, ADR 0021). The three kinds have one format with different cipher suites. Each store contains a copy of this file with the name `FORMAT.md`. With this file and the schema dictionary, a person can read a journal without NilPerit. With the recovery phrase or a password as well, a person can read a vault or a medium.

## 1. Conventions

1.1. The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY have the meanings that RFC 2119 gives them.

1.2. This document uses the terms in the [glossary](glossary.md). Each term has only the meaning that the glossary gives.

1.3. "TBD" marks a value that is not fixed yet. An implementation of a draft version MUST record the value that it uses in the schema dictionary of the store.

1.4. All multi-byte integers outside CBOR are little-endian.

1.5. This document uses American English spelling.

## 2. Principles

2.1. **Nothing is lost.** A change or a deletion at a source MUST NOT remove data from a store. Only retention rules can remove data.

2.2. **Truth and cache.** Truth is immutable data that NilPerit cannot make again. A cache is data that NilPerit can make again from the truth. A reader MUST be able to rebuild every cache from the truth.

2.2.1. The truth objects are: chunks, content objects, item records, journal entries, checkpoint trees, and archive trees. All other objects are caches.

2.3. **Damage stays local.** The loss of one file MUST NOT make other data unreadable. It can only make the data in that file unreadable.

2.4. **The current state is truth.** A person MUST be able to remove old history without an effect on the current state.

2.5. **No dependency on NilPerit.** A store contains its format specification, its schema dictionary, and reader software.

## 3. Keys

### 3.1. Root seed and recovery phrase

3.1.1. When a person creates the keys of a vault or a medium, NilPerit MUST make a root seed of 32 random bytes from a cryptographically secure random source. A journal has no root seed (see 7.4.1).

3.1.2. NilPerit MUST show the root seed to the person as a recovery phrase of 24 words. The word list and the encoding are BIP39 (English word list).

3.1.2.1. NilPerit uses BIP39 only for the mapping between the 32 bytes and the 24 words, including the checksum. It does not use a BIP39 passphrase. It does not use the BIP39 seed derivation (PBKDF2). The root seed is the 32 bytes that the 24 words encode. A reader MUST check the checksum of the words.

3.1.3. NilPerit MUST NOT store the root seed in plaintext in any store.

3.1.4. A medium MAY carry the root seed, wrapped in one or more key slots (see 3.4). A vault MUST NOT contain a copy of the root seed in any form. NilPerit MUST NOT write a key slot to a target that a third party controls.

3.1.5. A later version can split the root seed into shares with SLIP-39. TBD (see section 13).

### 3.2. Key derivation and hash domains

3.2.1. NilPerit derives all keys from the root seed. Each key has its own context string (domain separation).

3.2.2. Key derivation function: BLAKE3 `derive_key` mode. The context strings are in 3.2.5, 3.2.9, 3.3.2.2, 3.3.3, 3.3.7, and 3.3.8.

3.2.3. The derived keys are:

| Key | Type | Holder | Purpose |
|---|---|---|---|
| Read key | X-Wing key pair (X25519 + ML-KEM-768) | Owner (private part) | Opens item records and chunks in sealed packs |
| Writer key | 32-byte symmetric key | Vault | Encrypts objects that the vault reads again |

3.2.4. A vault has the public part of the read key and the writer key. A vault MUST NOT have the private part of the read key, unless the owner gives it explicitly. A vault MUST NOT write the writer key to any store. A journal has no key (see 7.4.1).

3.2.5. **Hash domains.** NilPerit makes four kinds of hash. Each kind is a hash domain. A hash in a hash domain is the BLAKE3 `derive_key` function with the context string of the domain, and with the input of the hash as the key material. The hash is 32 bytes. It uses no secret key: anyone can compute it.

| Hash domain | Context string |
|---|---|
| Object ID | `nilperit 2026-12-06 object-id` |
| Item key | `nilperit 2026-12-06 item-key` |
| Content hash | `nilperit 2026-12-06 content-hash` |
| Source ID | `nilperit 2026-12-06 source-id` |

3.2.6. Because the context strings are different, a value of one hash domain never equals a value of another hash domain, whatever the input. The function reads its input as a stream, so a writer can hash a large file without keeping it in memory.

3.2.7. A new kind of hash MUST have its own hash domain. The context strings are fixed for a format version. In a draft version, they can change.

3.2.8. A context string has the form: application, date, purpose. This is the convention of BLAKE3 for `derive_key`. The date has no meaning. It is not a version. Only the uniqueness of the string matters.

3.2.9. **Keys from the root seed.** NilPerit derives each of these keys with BLAKE3 `derive_key`. The key material is the root seed. Each key is 32 bytes:

| Key | Context string |
|---|---|
| Writer key | `nilperit 2026-11-22 writer-key` |
| Read key | `nilperit 2026-11-22 read-key` |

3.2.9.1. The 32 bytes of the read key are the decapsulation key of X-Wing (see 3.3.2.1). The public part of the read key is the encapsulation key that X-Wing makes from it.

3.2.10. A context string MUST be used for one purpose only. A hash domain and a key derivation never share one.

### 3.3. Cipher suites and encryption

3.3.1. Each pack has a cipher suite. The pack header names it (see 6.7.1.2). This draft defines two:

| Name | Protection | Used by |
|---|---|---|
| `none` | None. Integrity by hash (see 3.3.1.2). | A journal |
| `x-wing-draft-06+xchacha20-poly1305` | Sealed: XChaCha20-Poly1305 for the objects, and a pack key that is sealed with X-Wing (see 3.3.2) | A vault, a medium |

3.3.1.1. A sealed pack gives each object a key class. There are two key classes:

| Key class | Objects | Who can open |
|---|---|---|
| R (read) | Chunks, item records | Only the holder of the read key |
| W (writer) | Content objects, journal entries, checkpoint trees, archive trees, item map nodes, archive map nodes, object tables, snapshot headers, condemnation records, index segments | The vault and the owner |

3.3.1.2. A pack with `none` has no key class, no pack key, no nonce, and no AEAD tag. A reader checks the integrity of its objects with the object IDs (see 4.7), and the integrity of its object table with the check value of its trailer (see 6.7.3.4). A pack with `none` is never secret and never authenticated: anyone who can write the file can write any bytes. The checks find damage. They do not find an attacker.

3.3.1.3. A store has one cipher suite. Its config names it (see 7.2.2). A reader MUST reject a pack whose cipher suite is not the cipher suite of the store. A reader MUST reject a cipher suite that it does not know (see 6.6.3).

3.3.2. For R objects, each sealed pack has a random 32-byte pack key. NilPerit MUST seal the pack key to the public part of the read key. The seal uses a hybrid KEM that combines X25519 and ML-KEM-768. A reader needs both secrets to open the seal.

3.3.2.1. **KEM.** The key encapsulation algorithm is X-Wing, as in version 06 of the Internet-Draft draft-connolly-cfrg-xwing-kem. Its name is `x-wing-draft-06`, and it is part of the name of the cipher suite. The read key (see 3.2.9) is the decapsulation key. The public part of the read key is 1216 bytes. An encapsulation gives a ciphertext of 1120 bytes and a shared secret of 32 bytes.

3.3.2.2. **Sealing.** A writer seals a pack key as follows:

1. It encapsulates to the public part of the read key. This gives a shared secret and a ciphertext.
2. It derives the seal key. This is BLAKE3 `derive_key` with the context string `nilperit 2026-11-22 pack-seal` and the shared secret as key material. The seal key is 32 bytes.
3. It encrypts the pack key (32 bytes) with XChaCha20-Poly1305. The key is the seal key. The nonce is 24 random bytes. The associated data is the BLAKE3 hash of the header of the pack (see 6.7.3.4).
4. The seal is: the ciphertext of the encapsulation (1120 bytes), the nonce (24 bytes), the encrypted pack key (32 bytes), and the tag (16 bytes). It is 1192 bytes.

3.3.2.3. **Opening.** A reader MUST reject a pack whose cipher suite is not known. It MUST reject a seal that is not 1192 bytes. It decapsulates the ciphertext with the read key, derives the seal key in the same way, and decrypts. It MUST reject the seal when the tag is not correct.

3.3.2.4. The associated data binds the seal to the header of its pack. A changed header makes the seal fail.

3.3.2.5. A vault can seal, because it has the public part of the read key. It cannot open a seal, because it does not have the read key.

3.3.2.6. The layout of a pack treats the seal as opaque bytes with a size (see 6.7.3). A later cipher suite can have a seal of another size.

3.3.3. For W objects in sealed packs, NilPerit uses two keys. It derives them from the writer key with BLAKE3 `derive_key`. The key material is the writer key. The keys are 32 bytes:

| Key | Context string | Use |
|---|---|---|
| Pack object key | `nilperit 2026-11-22 pack-object` | W objects in the body of a pack |
| Pack table key | `nilperit 2026-11-22 pack-table` | The object table of a pack |

3.3.3.1. The keys do not depend on the pack. The random 24-byte nonces (see 3.3.5) make it safe to encrypt many objects with one key. Different purposes have different keys, so an object of one purpose is never valid for another purpose. Section 3.2.8 explains the form of the context strings.

3.3.4. One sealed pack can contain objects of both key classes. The object table (see 6.3) records the key class of each object.

3.3.5. Object encryption in a sealed pack: XChaCha20-Poly1305 (AEAD). Each object has its own random 24-byte nonce. The associated data of an object in a pack is in 6.7.2.3.

3.3.6. The owner can open objects of both key classes, because all keys derive from the root seed. A party without keys can open neither class. A journal needs no key to read.

3.3.7. Snapshot headers, condemnation records, and index segments are files outside packs. Each is one object. Its stored bytes are an encoded envelope.

3.3.7.1. In a sealed store each file is one W object. The bytes of the file are: a random nonce (24 bytes), the ciphertext, and the tag (16 bytes). The encryption is XChaCha20-Poly1305. The associated data is empty. The key depends on the kind of file. NilPerit derives it from the writer key with BLAKE3 `derive_key`. The key material is the writer key. The keys are 32 bytes:

| Kind of file | Context string |
|---|---|
| Snapshot header | `nilperit 2026-11-22 snapshot-header` |
| Condemnation record | `nilperit 2026-11-22 condemnation-record` |
| Index segment | `nilperit 2026-11-22 index-segment` |

3.3.7.2. A reader MUST reject a file of a sealed store when the tag is not correct (see 9.4). A reader MUST reject a file of 2^32 bytes or more before it allocates memory for it.

3.3.7.3. In a store with `none` the bytes of each file are: the stored bytes (the encoded envelope), followed by a check value. The check value is the BLAKE3 hash of the stored bytes (normal mode, no context string, 32 bytes). A reader MUST reject a file when the check value is not correct. The check value finds damage. It does not find an attacker.

3.3.8. The store config is plaintext CBOR, because a reader must read the format version and the cipher suite before it has keys. It contains no data of the owner. It ends with a 32-byte value (see 7.2.1). In a sealed store this value is a keyed BLAKE3 MAC. The MAC key is 32 bytes. NilPerit derives it from the writer key with BLAKE3 `derive_key`, with the context string `nilperit 2026-11-22 config-mac` and the writer key as key material. The MAC input is the bytes of the CBOR map. In a store with `none` the value is the BLAKE3 hash of the bytes of the CBOR map (normal mode, no context string). It is a check value, as in 3.3.7.3.

3.3.9. A vault MUST compare the public part of the read key in the store config with the public part that its own configuration gives. When they are different, the vault MUST stop. An attacker who changes the config must not make the vault seal data to a different key.

3.3.9.1. A reader that has the recovery phrase MUST derive the public part of the read key and compare it with the value in the store config. When they are different, the reader MUST stop and report a changed store config. This protects against a replica that was changed.

3.3.10. The lock file is plaintext and not authenticated. It contains only a holder ID and a heartbeat time (see 8.6.1). A changed lock file can stop a writer, but it cannot change data.

3.3.11. The format MUST record an algorithm ID for each algorithm that it uses: the cipher suite, hashing, and compression. This lets a later version change algorithms. The object table records the compression algorithm of each object (see 6.3.1).

### 3.4. Key slots

3.4.1. A medium has a file `keyslots` in its root (see 7.4.3). The file holds one or more key slots. A vault MUST NOT have a key slot. A journal has none.

3.4.2. A key slot holds the root seed, wrapped with a key that comes from one password. Each slot opens the root seed alone. The file is one deterministic CBOR map (see 4.2 and 4.6.2) with the key 1: an array of slots. A slot is a CBOR map with unsigned integer keys:

| Key | Field | CBOR type | Meaning |
|---|---|---|---|
| 1 | function | Text string | The key stretching function. This draft defines `argon2id`. |
| 2 | memory | Unsigned integer | Argon2id memory, in KiB |
| 3 | passes | Unsigned integer | Argon2id number of passes |
| 4 | lanes | Unsigned integer | Argon2id degree of parallelism |
| 5 | salt | Byte string, 16 bytes | Random bytes, new for each slot |
| 6 | nonce | Byte string, 24 bytes | Random bytes, new for each slot |
| 7 | wrapped seed | Byte string, 48 bytes | The root seed, encrypted: 32 bytes of ciphertext and the 16-byte tag |

3.4.3. **Wrapping.** The wrapping key is the output (32 bytes) of Argon2id (RFC 9106, version 0x13) with the password as UTF-8 bytes without any change, the salt, and the memory, passes and lanes of the slot. The wrapped seed is the XChaCha20-Poly1305 encryption of the root seed with the wrapping key and the nonce of the slot. The associated data is the store ID of the medium (see 7.2.2). A slot is therefore only valid for its medium.

3.4.4. **Opening.** A reader MUST reject a slot with a function that it does not know. It tries each slot with the password. It MUST reject a slot when the tag is not correct. A tag that is not correct means a wrong password or a damaged slot, and the reader cannot tell which. A reader SHOULD NOT run a slot with a memory above what it can allocate. TBD: limits (see section 13).

3.4.5. The writer chooses the memory, the passes and the lanes of a slot, and the slot records them. The format does not say which values to use. A writer SHOULD choose values that make a guess expensive on the computers of an attacker.

3.4.6. A writer adds or removes a slot by writing a new `keyslots` file (see 8.1). It MUST NOT remove the last slot that a person can open. Removing a slot does not remove data. It does not change the data keys: anyone who learned the root seed through a slot that was removed still has it.

3.4.7. The data on a medium is protected like the data in a vault: sealed packs, with keys that derive from the root seed (see 7.4.3). The password is not part of the data keys.

## 4. Encoding

4.1. All objects use CBOR (RFC 8949).

4.2. Encoders MUST use deterministic encoding (RFC 8949, section 4.2). The same object MUST always give the same bytes.

4.3. Maps use small unsigned integers as keys. The schema dictionary gives the name and the meaning of each key.

4.4. Each object is one envelope:

| Field | Meaning |
|---|---|
| type | Object type ID (unsigned integer) |
| schema | Schema version of this object type |
| body | The object fields |

4.4.1. The envelope is a CBOR map with the keys 0 (type), 1 (schema), and 2 (body). The body is a CBOR map with unsigned integer keys. The envelope contains the body as a CBOR item. It does not wrap the body in a byte string.

4.4.2. The stored bytes of an object are the encoded envelope. See 4.9.

4.4.3. **Object type IDs.** The type ID is an unsigned integer that fits in 32 bits. NilPerit MUST NOT use type ID 0. NilPerit MUST NOT change or reuse a type ID. This draft defines these type IDs:

| Type ID | Object type | Form |
|---|---|---|
| 1 | Chunk | Raw |
| 2 | Content object | Enveloped |
| 3 | Object table | Enveloped |
| 4 | Item record | Enveloped |
| 5 | Delta entry | Enveloped |
| 6 | Snapshot header | Enveloped |

4.4.4. A raw object has a type ID, but no envelope (see 4.7.2). The type ID is only an input of its object ID. TBD: type IDs of the other object types.

4.4.5. The object table (type ID 3) is not an object in the body of a pack. It is in the trailer and has no object ID (see 6.7.3).

4.5. A decoder MUST ignore map keys that it does not know. This makes a decoder resilient, for example against fields that a later schema version no longer uses. It is not a compatibility mechanism: compatibility comes from the format version and the schema version (see 4.5.1 and section 12).

4.5.1. A decoder MUST reject an object with a schema version that it does not know. A reader of a format version knows all schema versions of that format version and of the older format versions. An object with a higher schema version can only come from a bug or from damage, because an older reader stops when it finds a newer format version (see 12.3). Objects of different schema versions can exist in one store, because NilPerit upgrades a vault lazily (see 12.2).

4.6. The schema dictionary is in CDDL (RFC 8610). It lists each object type, each schema version, and each field: number, name, type, and description.

4.6.1. **Allowed CBOR items.** An object MUST contain only these CBOR items: unsigned integers, negative integers, byte strings, text strings, arrays, maps, false, true, and null. A decoder MUST reject tags, floating-point numbers, and other simple values. TBD: a later schema version can allow more item types.

4.6.2. **Strict decoding.** A decoder MUST reject stored bytes that are not deterministic CBOR. This includes: an integer or length that is not in the shortest form; an indefinite-length item; a map with duplicate keys or keys that are not in the order of RFC 8949, section 4.2.1; a text string that is not valid UTF-8; and bytes after the end of the object. Two different byte strings therefore cannot give the same object. A decoder MUST limit the nesting depth. The limit of this draft is 32.

4.7. **Object IDs.** The ID of each object is the hash of its stored bytes in the hash domain "object ID" (see 3.2.5). The hash input is the type ID as a 4-byte unsigned integer (little-endian), followed by the stored bytes. Size: 32 bytes.

4.7.1. The type ID comes from the object table (see 6.3.1). For an enveloped object, the type ID in the object table MUST be equal to the type in the envelope. A reader MUST reject the object when they are different.

4.7.2. Each object type is either enveloped or raw. The schema dictionary states which. The stored bytes of an enveloped object are the encoded envelope (see 4.4.2). The stored bytes of a raw object are its plaintext before compression. A raw object has no type in its bytes. For this reason, a raw object type MUST have key class R in a sealed pack. Today, only the chunk is raw.

4.8. The ID depends only on the stored bytes and the type ID. It does not depend on a key, a nonce, compression, or the cipher suite. The same object therefore has the same ID in all replicas and in all stores.

4.9. **No re-encoding.** NilPerit MUST NOT decode and encode a stored object again to compute its ID or to copy it. It MUST use the stored plaintext bytes. A decoder that ignores unknown fields (see 4.5) would otherwise remove them and change the ID.

## 5. Objects

### 5.1. Chunk (truth)

5.1.1. NilPerit cuts content into chunks with the algorithm of a chunking profile (see 5.2). This draft defines one algorithm: `fixed`.

5.1.2. The chunk ID is the object ID of the chunk (see 4.7): the hash of the plaintext chunk in the hash domain "object ID", with the type ID in front (see 4.7). Size: 32 bytes.

5.1.3. NilPerit MAY compress a chunk before encryption (see 6.6). The chunk ID does not depend on compression (see 4.7.2).

5.1.4. A chunk has key class R in a sealed pack.

### 5.2. Chunking profiles

5.2.1. The store config contains a table of chunking profiles (see 7.2). Each profile has: ID, algorithm, minimum size, average size, maximum size.

5.2.1.1. The ID is an unsigned integer. The IDs of this draft are 1, 2, and 3. NilPerit does not use the ID 0. Each ID occurs once in the table.

5.2.1.2. The minimum, average, and maximum sizes are unsigned integers below 2^32. The maximum size MUST NOT be above 2^30 bytes, because a chunk is an object (see 6.7.6). A reader MUST reject a store config that has a profile with a larger maximum size.

5.2.2. The table is append-only. NilPerit MUST NOT change or remove a profile.

5.2.3. NilPerit selects a profile from the properties of the data (size, media type, connector hint). It MUST NOT select a profile from the source.

5.2.4. Initial profiles. These values are for this draft. The sizes are in bytes.

| ID | Name | Use | Algorithm | Minimum size | Average size | Maximum size |
|---|---|---|---|---|---|---|
| 1 | default | Documents, email, general files | `fixed` | 0 | 0 | 262144 |
| 2 | large | Video, photos, archives | `fixed` | 0 | 0 | 2097152 |

5.2.4.1. **The algorithm `fixed`.** The content is cut into chunks of the same size, from the start to the end. The maximum size of the profile is the size of a chunk. The last chunk holds the rest and can be shorter. Content that is not larger than one chunk is one chunk. Content without data has no chunk (see 5.3.1.1). A profile with this algorithm MUST have the minimum size 0, the average size 0, and a maximum size above 0.

5.2.4.2. **Other algorithms.** The format can use other algorithms under other names. A reader does not need the chunking algorithm, because a content object lists its chunks. A content-defined algorithm, which cuts at places that depend on the content, can be added later as a new profile, for example when measurements show that it saves space for a connector (see pre-v1.md).

### 5.3. Content object (truth)

5.3.1. A content object is an enveloped object with type ID 2 and schema version 1. Fields:

| Key | Field | CBOR type | Meaning |
|---|---|---|---|
| 1 | chunks | Array of byte strings | The chunk IDs, in order. Each is 32 bytes. |
| 2 | size | Unsigned integer | The total size of the plaintext content, in bytes |
| 3 | content hash | Byte string, 32 bytes | The BLAKE3 hash of the full plaintext (hash domain: content hash, see 3.2.5) |
| 4 | chunking profile | Unsigned integer | The ID of the chunking profile (see 5.2.1). It fits in 32 bits. |

5.3.1.1. The same chunk ID can appear more than once in the chunk list. A content without data has an empty chunk list and size 0.

5.3.1.2. A decoder MUST reject a content object when a field is missing, or when a field has another CBOR type or size than the table gives.

5.3.2. A content object has key class W in a sealed pack. This lets a vault find all chunks that an item uses, without the read key.

### 5.4. Item record (truth)

5.4.1. An item record is an enveloped object with type ID 4 and schema version 1. The body has these fields:

| Key | Field | CBOR type | Meaning |
|---|---|---|---|
| 1 | source ID | Byte string, 16 bytes | The source of the item (see 5.4.5.1) |
| 2 | native ID | Byte string | The ID that the source gives to the item (see 5.4.5.2) |
| 3 | title | Text string | A name to show, for example the subject of an email or the name of a file. It can be empty. |
| 4 | modified | Integer | The time of the last change at the source (see 5.4.5.3). The field is not present when the source has no such time. |
| 5 | created | Integer | The time of creation at the source (see 5.4.5.3). The field is not present when the source has no such time. |
| 6 | size | Unsigned integer | The sum of the sizes of the content objects of the item, in bytes |
| 7 | media type | Text string | The media type (RFC 6838), for example `text/plain`. The field is not present when it is not known. |
| 8 | metadata | Any CBOR item | Metadata that only the connector understands. The store does not interpret it. The field is not present when there is none. |
| 9 | content | Array of byte strings, 32 bytes each | The object IDs of the content objects of the item, in an order that the connector defines. An item without content has an empty array. |

5.4.1.1. A reader MUST reject an item record that has no field 1, 2, 3, 6, or 9, or that has a field with another CBOR type or size than the table gives.

5.4.1.2. The native ID MUST be the native ID that the writer used to make the item key (see 5.6.5).

5.4.1.3. The metadata can be any CBOR item that 4.6.1 allows. It is deterministic CBOR like all of the object.

5.4.2. An item record MUST contain enough data to show the item without other objects, except its content.

5.4.3. An item record has key class R in a sealed pack.

5.4.4. NilPerit MUST store raw originals byte for byte. Example: a Gmail message is stored as raw RFC 822 data.

5.4.5. **Fields that more than one object uses.**

5.4.5.1. A source ID is 16 bytes. NilPerit derives it from the name of the source: the first 16 bytes of the hash of the name in the hash domain "source ID" (see 3.2.5). The hash input is the bytes of the name as UTF-8 text, without a size and without any change. A name MUST have at least 1 byte. The same name gives the same source ID in every run, so a writer needs no stored state to find the journal chain of a source. A source ID is not secret: anyone can test a name against it. The source ID is in item records, journal entries, and snapshot headers.

5.4.5.2. A native ID is a byte string of at least 1 byte. It is not a text string, because the names of files are not always valid text. The connector defines the meaning. Examples: a Gmail message ID, or the path of a file relative to the selected folder.

5.4.5.3. A time is an integer: the number of milliseconds since 1970-01-01 00:00:00 UTC. A time before 1970 is a negative integer. A time MUST fit in a signed integer of 64 bits. A connector that knows a more exact time can put it in the metadata of the item record (see 5.4.1).

### 5.5. Journal entries (truth)

5.5.1. Each source has one journal chain. A journal chain is a chain of journal entries. Each entry points to its parent entry and has a sequence number: the sequence number of its parent plus one.

5.5.2. A **delta entry** is an enveloped object with type ID 5 and schema version 1. The body has these fields:

| Key | Field | CBOR type | Meaning |
|---|---|---|---|
| 1 | source ID | Byte string, 16 bytes | The source of the journal chain |
| 2 | sequence number | Unsigned integer | The sequence number of the entry (see 5.5.1). The first entry of a journal chain has sequence number 1. |
| 3 | parent | Byte string, 32 bytes | The object ID of the parent entry. The field is not present in the first entry of a journal chain. |
| 4 | snapshot ID | Byte string, 16 bytes | The ID of the snapshot that this entry belongs to (see 5.9.1.1) |
| 5 | time | Integer | The time of the snapshot (see 5.4.5.3) |
| 6 | connector cursor | Byte string | The connector cursor after this entry. The field is not present when the connector has no cursor. |
| 7 | changed | Array of changes | The items that are new or that have a new version |
| 8 | deleted | Array of byte strings, 32 bytes each | The item keys of the items that the source no longer has |

5.5.2.1. A change is an array of 3 items: the item key (a byte string of 32 bytes), the object ID of the item record (a byte string of 32 bytes), and the object IDs of the content objects (an array of byte strings of 32 bytes each, as in field 9 of the item record). A change does not say if the item is new. A reader finds this out from the state before the entry.

5.5.2.2. In each of the arrays 7 and 8, the entries are in ascending order of the bytes of the item key. An item key MUST NOT occur more than once in the whole delta entry. Then the same changes always make the same bytes.

5.5.2.3. A reader that replays a delta entry sets the item record and the content objects of each item of the array 7. It removes the items of the array 8.

5.5.2.4. The field 3 (parent) is present if and only if the sequence number is above 1. A reader that follows the chain MUST check that the sequence number of an entry is the sequence number of its parent plus 1.

5.5.2.5. A writer SHOULD write one delta entry for each commit (see 8.4). A very large first synchronization is therefore not one very large delta entry.

5.5.3. A **checkpoint** contains the complete state of the source at one time. It contains:

- the connector cursor of that state;
- the **checkpoint tree**: all items that exist at that time;
- the **archive tree**: all item versions that do not exist at that time but that item retention still keeps (old versions and deleted items), each with the time NilPerit saw it first and the time NilPerit saw it last.

5.5.3.1. The connector cursor of a checkpoint MUST be the connector cursor that the source had in the state that the checkpoint contains. A checkpoint that replaces a range of journal entries (see 11.3.1) MUST contain the connector cursor of the last entry in that range.

5.5.4. Checkpoint trees and archive trees are truth. Their nodes are stored in data packs.

5.5.5. The current state of a source is the newest checkpoint plus all delta entries after it.

5.5.5.1. The current connector cursor of a source is the connector cursor in its journal head (see 5.5.8). It does not matter if the journal head is a delta entry or a checkpoint. A connector MUST continue from this cursor. NilPerit MUST NOT use the cursor of an orphan. Without a cursor, a connector has to read the whole source again.

5.5.6. NilPerit MUST write a checkpoint after a configurable number of delta entries or after a configurable time.

5.5.7. Journal entries, checkpoint trees, and archive trees have key class W in a sealed pack.

5.5.8. **Journal head.** The head of a journal chain is the journal entry that the newest authenticated snapshot header of that source names (see 5.9). A journal entry that no snapshot header names, and that is not an ancestor of the head, is an orphan (see 8.5).

5.5.8.1. The newest snapshot header is the header with the highest sequence number in its journal position. NilPerit uses the time in the header only to select between headers with the same sequence number. It MUST NOT use time alone, because clocks can be wrong.

5.5.9. A new journal entry MUST use the current head as its parent. NilPerit MUST NOT use an orphan entry as a parent.

5.5.10. When all snapshot headers of a source are missing or damaged, a reader selects the head as follows:

1. It finds all journal entries of the source whose referenced objects are all present and valid, and whose chain of parents back to a checkpoint is also valid.
2. From these entries, it selects the entry with the highest sequence number.
3. When two entries have the same sequence number, it selects the entry with the latest time.
4. All other entries that are not ancestors of the selected head are orphans.

This procedure can select an entry that was complete but not committed. That is safe, because all objects that the entry references are present and valid.

5.5.11. A **fork** is two journal entries with the same parent, where each entry is named by an authenticated snapshot header or is an ancestor of such an entry. A fork can only come from two writers or from damage. A reader MUST report a fork. It MUST NOT discard either branch. A sweep MUST NOT remove a branch of a fork until the owner decides.

5.5.12. An orphan with the same parent as a committed entry is not a fork. Example: a crash leaves an uncommitted entry E5 with parent E4. The next run writes E5′ with parent E4 and commits it. E5 stays an orphan, and a sweep removes it after the grace period (see 8.5). E5 and E5′ have the same sequence number; this is not an error.

### 5.6. Trees

5.6.1. Checkpoint trees, archive trees, item maps, and archive maps all use the same structure: a sorted, content-addressed tree (prolly tree).

5.6.2. Trees share all unchanged subtrees. A new tree stores only the nodes that changed.

5.6.3. Leaf entries of a checkpoint tree and of an item map: item key → item record ID and content object IDs.

5.6.4. Leaf entries of an archive tree and of an archive map: item key and item record ID → content object IDs, time first seen, time last seen.

5.6.5. The item key is the hash of the source ID and the native ID in the hash domain "item key" (see 3.2.5). The hash input is: the size of the source ID as a 4-byte unsigned integer (little-endian), the source ID, the size of the native ID as a 4-byte unsigned integer (little-endian), and the native ID. The sizes make the input unambiguous.

5.6.6. Object IDs, item keys, content hashes, and source IDs use different hash domains (see 3.2.5).

### 5.7. Item map (cache)

5.7.1. An item map shows all items of a source at one snapshot.

5.7.2. NilPerit makes an item map from the newest checkpoint tree before that snapshot plus the delta entries up to that snapshot.

5.7.3. Item map nodes have key class W in a sealed pack.

### 5.8. Archive map (cache)

5.8.1. An archive map shows each item version that a source ever had and that retention still keeps, with the time NilPerit saw it first and the time NilPerit saw it last.

5.8.2. NilPerit makes the archive map from the newest archive tree plus all delta entries after it.

5.8.3. Archive map nodes have key class W in a sealed pack.

### 5.9. Snapshot header (cache)

5.9.1. A snapshot header is an enveloped object with type ID 6 and schema version 1. The body has these fields:

| Key | Field | CBOR type | Meaning |
|---|---|---|---|
| 1 | source ID | Byte string, 16 bytes | The source of the snapshot |
| 2 | snapshot ID | Byte string, 16 bytes | The ID of the snapshot (see 5.9.1.1) |
| 3 | time | Integer | The time of the snapshot (see 5.4.5.3) |
| 4 | item map root | Byte string, 32 bytes | The object ID of the root of the item map. The field is not present while the writer makes no item maps. |
| 5 | parent snapshot | Byte string, 16 bytes | The snapshot ID of the previous snapshot of the source. The field is not present in the first snapshot. |
| 6 | journal entry | Byte string, 32 bytes | The object ID of the journal entry that is the head after this snapshot |
| 7 | journal sequence | Unsigned integer | The sequence number of that journal entry. Fields 6 and 7 are the journal position. |
| 8 | statistics | Map | A map with the unsigned integer keys 1 (the number of items that exist) and 2 (the sum of their sizes in bytes). The field is not present when the writer has no statistics. |
| 9 | store | Map | A copy of the essential fields of the store config (see 7.2.7): the keys 1, 3, 4, 5, and 6 of the map in 7.2.2, with the same values. The key 6 is present if and only if the config has it. |

5.9.1.1. A snapshot ID is 16 random bytes. The writer makes a new one for each snapshot. The ID and the name of its file say nothing about the time or the order of the snapshot. The time is in the field `time`, and the sequence number gives the order (see 5.5.8.1), because clocks can be wrong.

5.9.2. A snapshot header is a file outside packs (see 3.3.7). In a sealed store it is one W object, and all its fields, including the statistics, are encrypted. In a journal it is plain, with a check value.

5.9.3. NilPerit can make a snapshot header again from the journal chain (see 5.5.10).

5.9.4. A snapshot header is a file in the directory `snapshots/` of the store. Its name is the snapshot ID in lowercase hexadecimal (32 characters). The bytes of the file are as in 3.3.7.1 (sealed store) or 3.3.7.3 (journal).

5.9.5. A reader MUST ignore a snapshot header when the name of its file is not the snapshot ID in the header, or when its store ID is not the store ID of the store config that the reader uses.

## 6. Packs

6.1. A pack is an immutable file. Default target size: 16 MiB. A target MAY use a different size.

6.2. There are two pack classes:

- **Data packs** contain truth: chunks, content objects, item records, journal entries, checkpoint tree nodes, archive tree nodes. An item record SHOULD be in the same data pack as the chunks of its content.
- **Metadata packs** contain caches: item map nodes, archive map nodes, copies of item records.

6.3. Pack layout:

| Part | Content |
|---|---|
| Header | Magic bytes, header size, and a CBOR map with the format version, the pack class, the cipher suite, and the hash name (see 6.7.1) |
| Body | Packed objects, one after the other (see 6.7.2) |
| Trailer | In a sealed pack: the sealed pack key (only when the pack contains R objects) and the object table. With `none`: the object table and a check value (see 6.7.3) |
| Footer | A record of 24 bytes at the end of the file (see 6.7.4) |

6.3.1. The object table lists each object in the pack. For each object, it gives:

| Field | Meaning |
|---|---|
| object ID | The object ID (see 4.7) |
| object type | The type ID (see 4.4.3) |
| key class | "R" or "W", as a text string (see 3.3.1.1). A pack with `none` has no key class, so its entries have no such field. |
| offset | The position of the first byte of the packed object, counted from the start of the pack file |
| packed size | The size of the packed object in bytes (see 6.7.2). In a sealed pack: the nonce, the encrypted bytes, and the tag. With `none`: the compressed bytes. |
| compression | The name of the compression algorithm, as a text string (see 6.6) |
| unpacked size | The size of the stored bytes of the object (see 4.7.2), in bytes. This is the size before compression. |

6.3.2. In a sealed pack the object table has key class W. A vault can read it without the read key. This lets the vault rebuild the index and run a sweep. In a pack with `none` the object table is plain.

6.3.3. The object table contains only opaque values. It MUST NOT contain titles, file names, or other plaintext data of the owner.

6.4. The name of a pack is the BLAKE3 hash of the complete file, in lowercase hexadecimal. Anyone can verify a pack without keys.

6.5. NilPerit SHOULD NOT put objects of sources with different priorities in the same pack.

### 6.6. Compression

6.6.1. A writer compresses the stored bytes of an object before it encrypts them. In a pack with `none` it compresses them before it stores them. A reader decrypts an object (only in a sealed pack) and then decompresses the bytes. The object ID does not depend on compression (see 4.7.2).

6.6.2. The compression field of the object table (see 6.3.1) names the algorithm. A name is a text string of lowercase ASCII characters. This draft defines these names:

| Name | Meaning |
|---|---|
| none | The bytes are not changed. |
| deflate | One DEFLATE stream (RFC 1951). It has no zlib header and no gzip header. |

6.6.3. A reader MUST reject a pack that has an object with a compression name that it does not know. It MUST NOT guess. This is the same rule as 6.7.1.3 for the algorithm names of the header, and as 4.5.1 for schema versions: an older reader stops at a newer format version (see 12.3), so an unknown name can only come from a bug or from damage.

6.6.4. **Reading.** In a sealed pack, a reader MUST check the AEAD tag of an object before it decompresses the object (see 9.3). The tag covers the compressed bytes. A pack with `none` has no tag, and the same limits on the output apply. A reader MUST decompress an object to exactly the unpacked size of the object table. It MUST stop and reject the object when the output is longer than the unpacked size, and when the output is shorter. For the name "none", the decrypted bytes MUST have the unpacked size. A reader MUST then check the object ID (see 4.7). It needs no key for this.

6.6.5. The writer chooses the algorithm of each object. The format does not say how. A writer MAY keep an object uncompressed when compression does not make it smaller.

6.6.6. Two replicas can store the same object with different algorithms (see 10.3).

6.6.7. NilPerit MUST NOT compress files outside packs (see 3.3.7).

6.6.8. A vault can write objects that have a correct AEAD tag, because it has the writer key and the public part of the read key. A compromised vault can therefore write compressed bytes that an attacker made. In a pack with `none`, anyone who can write the file can do so. A decompressor MUST be safe against such input: it MUST NOT use unsafe code that depends on the input, and it MUST limit its output to the unpacked size (see 6.6.4).

6.6.9. The unpacked size and the packed size allow a reader to report the effect of compression without a read key.

### 6.7. Pack file format

6.7.1. **Header.** A pack starts with the header:

| Part | Size | Content |
|---|---|---|
| magic bytes | 8 bytes | `89 4e 50 4b 0d 0a 1a 0a` |
| header size | 4 bytes | The size of the header map in bytes, as an unsigned integer (little-endian) |
| header map | The header size | A CBOR map (see 6.7.1.2) |

6.7.1.1. A reader MUST reject a file that does not start with the magic bytes. A reader MUST reject a header size above 65536.

6.7.1.2. The header map is deterministic CBOR (see 4.2 and 4.6.2). It has unsigned integer keys. A reader ignores keys that it does not know (see 4.5). The keys are:

| Key | Field | CBOR type | Meaning |
|---|---|---|---|
| 1 | format version | Unsigned integer | The format version of the store (see 12.1) |
| 2 | pack class | Unsigned integer | 0 for a data pack, 1 for a metadata pack (see 6.2) |
| 3 | cipher suite | Text string | The cipher suite of the pack (see 3.3.1). This draft defines `none` and `x-wing-draft-06+xchacha20-poly1305`. |
| 4 | hash | Text string | The hash algorithm of object IDs and pack names. This draft defines `blake3`. |

6.7.1.3. A reader MUST stop when the format version is higher than the version that it knows (see 9.5). A reader MUST reject a pack with a cipher suite name or a hash name that it does not know (see 6.6.3).

6.7.1.4. The header is not encrypted. It contains no data of the owner. In a sealed pack the associated data of the object table authenticates it, and in a pack with `none` the check value of the trailer covers it (see 6.7.3.4). The header repeats the cipher suite and the hash name of the store config. A reader can therefore read a pack when the store config is lost (see 10.7).

6.7.2. **Body.** The body starts directly after the header and ends where the trailer starts. It contains the packed objects, one after the other, without gaps. In a sealed pack a packed object is:

| Part | Size | Content |
|---|---|---|
| nonce | 24 bytes | A random value. A writer makes a new one for each packed object. |
| ciphertext | The compressed size | The XChaCha20-Poly1305 encryption of the compressed stored bytes (see 6.6.1) |
| tag | 16 bytes | The AEAD tag |

6.7.2.1. In a sealed pack, the packed size of an object is 40 bytes more than its compressed size. With the compression name "none", the compressed size is the unpacked size. In a pack with the cipher suite `none`, a packed object is the compressed bytes and nothing else: no nonce, no ciphertext framing and no tag. Its packed size is its compressed size.

6.7.2.2. In a sealed pack, NilPerit encrypts an R object with the pack key. It encrypts a W object with the pack object key (see 3.3.3).

6.7.2.3. In a sealed pack, the associated data of a packed object is the object ID (32 bytes), followed by the type ID as 4 bytes (little-endian). A packed object is therefore only valid for the object ID and the type ID of its entry in the object table. When an attacker moves it to another entry, the tag check fails. A reader MUST check the tag before it decompresses the bytes (see 6.6.4).

6.7.2.4. In a sealed pack, a writer MUST NOT use the same nonce twice with the same key.

6.7.3. **Trailer.** The trailer follows the body. In a sealed pack it is:

| Part | Size | Content |
|---|---|---|
| seal size | 4 bytes | The size of the sealed pack key in bytes, as an unsigned integer (little-endian) |
| sealed pack key | The seal size | The pack key, sealed to the public part of the read key (see 3.3.2). The format treats it as opaque bytes. |
| object table | The rest of the trailer | A packed object (see 6.7.2) |

6.7.3.1. In a sealed pack, the seal size is 0 when the pack has no R objects. The seal size MUST NOT be above 65536. A reader MUST reject a pack that has an R object and a seal size of 0.

6.7.3.2. The plaintext of the object table is an encoded envelope (see 4.4) with type ID 3, schema version 1, and a body with one field: key 1, an array of entries. In a sealed pack the object table is encrypted with the pack table key (see 3.3.3). In a pack with `none` it is stored as it is. It is not an object in the body of a pack. It has no object ID.

6.7.3.3. In a sealed pack each entry is an array of 7 items, in this order. In a pack with `none` each entry is an array of 6 items: the same, without the item at position 3 (the key class), so that the positions 4 to 7 become 3 to 6.

| Position | Field | CBOR type |
|---|---|---|
| 1 | object ID | Byte string, 32 bytes |
| 2 | object type | Unsigned integer, below 2^32 |
| 3 | key class | Text string, "R" or "W" |
| 4 | offset | Unsigned integer |
| 5 | packed size | Unsigned integer |
| 6 | compression | Text string (see 6.6.2) |
| 7 | unpacked size | Unsigned integer |

6.7.3.4. In a sealed pack, the associated data of the object table is the BLAKE3 hash of the header: all bytes from the start of the pack up to the end of the header map. The hash is 32 bytes. This authenticates the header. In a pack with `none`, the check value is the BLAKE3 hash (normal mode, 32 bytes) of the bytes of the header followed by the plaintext bytes of the object table. A reader MUST reject the pack when the check value is not correct. The check value finds damage. It does not find an attacker.

6.7.3.5. The entries are in the order of the body. A reader MUST reject the pack when:

- the offset of the first entry is not the end of the header;
- the offset of another entry is not the offset of the entry before it plus the packed size of that entry;
- the last packed object does not end where the trailer starts;
- an object ID occurs more than once;
- a key class is not "R" or "W" (sealed pack);
- a compression name is not known (see 6.6.3);
- a packed size is below 40 (sealed pack);
- a size is above a limit of 6.7.6.

6.7.3.6. A pack can have no objects. Its object table has no entries, and its trailer starts where its header ends. Such a pack has no use, but it is not an error.

6.7.3.7. In a pack with `none` the trailer is: the plaintext of the object table (see 6.7.3.2), followed by a check value of 32 bytes (see 6.7.3.4). It has no seal size and no seal.

6.7.4. **Footer.** The last 24 bytes of a pack are the footer:

| Part | Size | Content |
|---|---|---|
| trailer offset | 8 bytes | The position of the first byte of the trailer, counted from the start of the file. An unsigned integer (little-endian). |
| trailer size | 4 bytes | The size of the trailer in bytes. An unsigned integer (little-endian). |
| format version | 4 bytes | The format version, as in the header. An unsigned integer (little-endian). |
| end magic | 8 bytes | `4e 50 4b 2d 45 4e 44 0a` (the ASCII text "NPK-END" and a line feed) |

6.7.4.1. A reader MUST reject a pack when: the end magic is not correct; the trailer offset plus the trailer size plus 24 is not the size of the file; the trailer offset is before the end of the header; or the format version of the footer is not the format version of the header.

6.7.4.2. With the footer, a reader finds the trailer with one read of the end of the file. It needs no other information.

6.7.5. **Reading a pack.** A reader reads a pack as follows:

1. It reads the footer and checks it (see 6.7.4.1).
2. It reads the trailer.
3. It reads the header and checks it (see 6.7.1).
4. In a sealed pack, it decrypts the object table with the pack table key and the associated data of 6.7.3.4. It rejects the pack when the tag is not correct. In a pack with `none`, it checks the check value of 6.7.3.4. It decodes the envelope and the entries, and checks them (see 6.7.3.5).
5. For each object that it needs, it reads the packed object (a read of the range that its entry gives), checks the tag (sealed pack), decompresses the bytes, and checks the object ID (see 6.7.2 and 6.6.4).

6.7.6. **Limits.** A reader MUST check these limits before it allocates memory for the data:

| Item | Limit |
|---|---|
| Header size | At most 65536 bytes |
| Seal size | At most 65536 bytes |
| Trailer size | At most 2^28 bytes (256 MiB) |
| Packed size of an object | At most 2^30 bytes (1 GiB) |
| Unpacked size of an object | At most 2^30 bytes (1 GiB) |

6.7.6.1. Offsets in the object table and in the footer are 64-bit values. A pack can be larger than 4 GiB.

6.7.6.2. The limits do not limit the size of a file, of a store, or the number of packs. NilPerit cuts content into chunks (see 5.1) and a pack holds many objects. The limits only reject sizes that no writer makes.

6.7.6.3. A reader MAY apply lower limits when it has little memory, for example in a browser. It then reports that an object is too large for this reader. This is not an error of the format.

6.7.6.4. A writer MUST NOT write an object with a packed size or an unpacked size above the limit. A reader rejects the whole pack of such an object (see 6.7.3.5). In a sealed pack the packed size is 40 bytes more than the compressed size (see 6.7.2.1), so an object that does not compress can have at most 2^30 − 40 bytes.

6.7.6.5. A reader needs memory for two copies of an object at one time: the packed bytes and the decrypted bytes, and then the decrypted bytes and the unpacked bytes. With the limit above, this is about 2 GiB.

6.7.7. **Damage.** The pack is the unit of damage. When a byte of a pack is damaged, the hash of the file no longer agrees with the name (see 9.2). When the trailer or the footer is damaged, a reader cannot read any object of the pack, because the object table (and in a sealed pack the sealed pack key) are in the trailer. NilPerit repairs a pack from another replica or from parity data (see 10.3 and 10.4).

## 7. Store layouts

A store is a journal, a vault, or a medium (ADR 0021). The three kinds use the same packs, objects and config. They differ in the cipher suite, and in a few files.

```
journal/                    cipher suite none; no key
  config-a, config-b        store config, two copies (plaintext, with a check value)
  FORMAT.md                 copy of this specification (docs/format.md)
  schema/                   schema dictionary (CDDL)
  recovery/                 bundled reader software
  packs/ab/ab12…            packs; subdirectory = first two characters of the name
  index/                    index segments (cache)
  snapshots/                snapshot headers (cache)
  condemned/                condemnation records
  locks/                    writer lock (plaintext)

vault/                      sealed; the same files as a journal
                            the config has the read public key and a MAC
                            index segments, snapshot headers and condemnation records are W objects

medium/                     sealed; the same files as a vault, and:
  keyslots                  key slots (see 3.4)
```

7.1. FORMAT.md, schema/, and recovery/ are plaintext. They contain no data of the owner.

7.2. **Store config.** The store config is a plaintext file. It contains no data of the owner. The store has two copies of it, in the root of the store: `config-a` and `config-b`.

7.2.1. A config file is the bytes of one deterministic CBOR map (see 4.2 and 4.6.2), followed by a value of 32 bytes (see 3.3.8): a MAC in a sealed store, or a check value in a store with `none`. A reader MUST reject a config file of more than 1 MiB.

7.2.2. The map has unsigned integer keys. A reader ignores keys that it does not know (see 4.5). The keys are:

| Key | Field | CBOR type | Meaning |
|---|---|---|---|
| 1 | format version | Unsigned integer | The format version of the store (see 12.1) |
| 2 | config sequence | Unsigned integer | The number of the version of the config. It is 1 when NilPerit creates the store, and grows by 1 with each change. |
| 3 | store ID | Byte string, 16 bytes | Random bytes that NilPerit makes when it creates the store. They tell the replicas of one store apart from other stores. |
| 4 | cipher suite | Text string | The cipher suite of all packs of the store (see 3.3.1) |
| 5 | hash | Text string | The hash algorithm, as in the pack header |
| 6 | read public key | Byte string | The public part of the read key (see 3.2.9.1). The field is present if and only if the cipher suite is not `none`. For `x-wing-draft-06+xchacha20-poly1305` it is 1216 bytes. |
| 7 | chunking profiles | Array | The table of chunking profiles (see 5.2). Each profile is an array of 5 items: the ID, the algorithm (a text string), the minimum size, the average size, and the maximum size (unsigned integers). |

7.2.3. The table of chunking profiles is append-only (see 5.2.2). A change adds profiles at the end and grows the config sequence by 1.

7.2.4. A reader MUST stop when the format version is higher than the version that it knows (see 9.5). The config is plaintext, so a reader can read the format version and the cipher suite before it has keys. A reader without keys cannot check the MAC of a sealed store. It MUST NOT trust the fields for more than to learn which version and cipher suite it needs.

7.2.5. **Writing.** A writer writes both copies for each change. For each copy, it writes the file with a temporary name, syncs it, and then gives it the final name (see 8.1). It writes `config-a` first and `config-b` second. After a crash, the two copies can have different config sequences.

7.2.6. **Reading.** A reader reads the store config as follows:

1. It reads both files. It ignores a file that is missing, that is not deterministic CBOR, or whose MAC or check value is not correct. A reader of a sealed store without the writer key cannot check the MAC (see 7.2.4).
2. It uses the valid file with the highest config sequence.
3. When two valid files have the same config sequence but different bytes, the reader MUST stop and report a changed store config.
4. When no file is valid, the reader MUST stop. Salvage (see 10.7) can rebuild the essential fields from snapshot headers.

7.2.7. The essential fields are the format version, the store ID, the cipher suite, the hash name, and the read public key (when there is one). Snapshot headers contain a copy of them (see 5.9.1). The chunking profiles are not essential for reading, because only a writer needs them.

7.2.8. The check of the read public key in 3.3.9 and 3.3.9.1 applies to the store config that the reader uses.

7.3. recovery/ MUST contain a reader for the format version of the store. TBD: exact contents and file names.

7.4. **Kinds of store.**

7.4.1. A **journal** has the cipher suite `none`. It has no read public key, no key, and no key slot. All its files are plain and have check values. A journal MUST NOT be encrypted by NilPerit. A person who wants encryption at rest uses the encryption of the disk, or a vault on the same disk.

7.4.2. A **vault** has a sealed cipher suite. Its config has the read public key. A vault MUST NOT have a key slot, because a vault can be on a system that the owner does not control (see 3.1.4).

7.4.3. A **medium** has a sealed cipher suite, like a vault, and a file `keyslots` (see 3.4). The data keys are the keys of the root seed, as in a vault. A medium can therefore be read with the root seed from a key slot or from the recovery phrase.

7.4.4. NilPerit never converts a pack from one cipher suite to another by changing its bytes. A tool that copies data from one store to another reads the stored bytes of each object (see 4.9) and writes them into new packs of the target. The object IDs do not change, because they come from the stored bytes (see 4.8). Caches, such as snapshot headers and index segments, are made again by the target.

7.4.5. A store of one kind cannot contain packs of another kind (see 3.3.1.3). A journal that feeds a vault is a different store.

## 8. Commit procedure

8.1. NilPerit writes each file with a temporary name. It syncs the file to the storage device (fsync). Then it gives the file its final name.

8.2. The order is:

1. Data packs.
2. Metadata packs.
3. Index segments.
4. Snapshot header.

8.3. The snapshot header completes the commit. Before that step, the new data is not part of the store. The journal entry that the snapshot header names becomes the journal head (see 5.5.8).

8.4. During a long synchronization, NilPerit SHOULD commit at intervals (for example every N MiB or every N minutes). A failure then loses only the work since the last commit.

8.4.1. A delta entry is an object, and an object is at most 2^30 bytes (see 6.7.6). A delta entry grows with the items that changed since the last commit. A writer MUST commit before a delta entry reaches this limit. It MUST write the keys of a long list of deleted items in several commits, each with the cursor of the commit before it, and the last one with the new cursor.

8.5. A file that is not part of a commit is an orphan. An orphan is not an error. A later run can use it, or a sweep removes it.

8.6. Only one writing process can write to a store at a time. The writer MUST hold the writer lock.

8.6.1. The writer lock is the file `locks/writer`. Its bytes are one deterministic CBOR map (see 4.2 and 4.6.2) with unsigned integer keys. A reader of the file ignores keys that it does not know (see 4.5). It MUST reject a file of more than 1024 bytes. The keys are:

| Key | Field | CBOR type | Meaning |
|---|---|---|---|
| 1 | holder ID | Byte string, 16 bytes | Random bytes that the writer makes each time that it takes the lock. They tell this holder from every other holder, also from another run of the same tool. |
| 2 | heartbeat | Integer | The time of the last heartbeat of the holder, by the clock of the holder (see 5.4.5.3) |

8.6.2. **Taking.** A writer takes the lock by creating the file, in one atomic step that fails when the file exists. When the file exists, the writer reads it, and then:

1. When the file is not a valid lock file, the writer MUST NOT take the lock. It stops and tells the owner, who decides.
2. When the heartbeat is not older than the staleness limit, the writer MUST NOT take the lock. The staleness limit is configurable. The writer compares with its own clock.
3. When the heartbeat is older, the writer MAY take the lock. It deletes the file and creates it as above. When the creation fails, another writer took the lock first, and the writer stops.

8.6.3. **Holding.** The holder writes the lock again with a new heartbeat at intervals that are shorter than the staleness limit, and before it writes the snapshot header of a commit (see 8.3). Before it writes, it reads the file. When the file is missing or names another holder, the writer has lost the lock. It MUST stop and MUST NOT write the snapshot header.

8.6.4. **Releasing.** The holder deletes the file when the file names its holder ID. In any other case it does not delete the file.

8.6.5. The lock protects against two runs by mistake. It is not a strong lock. Two writers can both write, for example when a holder pauses for longer than the staleness limit and then continues, when two clocks differ by more than the limit, or when two writers take over the same stale lock at the same moment. The staleness limit SHOULD be much longer than the largest clock difference and the longest pause that a writer expects. A fork (see 5.5.11) shows that it happened. No data is lost.

8.7. Readers do not need a lock, because files do not change.

## 9. Reading and verification

9.1. A reader MUST NOT trust the file system. Some targets (for example exFAT or FAT32 media) do not rename files atomically.

9.2. A reader that reads a whole pack MUST ignore it when the hash of the file does not agree with its name. A reader that reads parts of a pack (see 6.7.5) cannot check the name. It relies on the tags, which check every part that it uses. A scrub checks the names (see 10.1).

9.3. A reader MUST reject an object of a sealed pack when its AEAD tag is not correct. A reader MUST reject an object whose object ID is not correct (see 4.7).

9.4. A reader MUST reject a snapshot header, condemnation record, or index segment when its AEAD tag (sealed store) or its check value (journal) is not correct. It MUST reject a store config when its MAC or check value is not correct (see 3.3.7 and 3.3.8).

9.5. When the format version of a store is higher than the version that the reader knows, the reader MUST stop. It MUST tell the person to use a newer version or the bundled reader of the store.

9.6. From format version 1 on, a reader MUST be able to read all older format versions (see 12.5).

## 10. Integrity and repair

10.1. A scrub reads stored data and verifies pack hashes, AEAD tags (sealed packs), check values (packs with `none`), and object IDs.

10.2. For a large store, a scrub MAY verify a different sample of packs each time.

10.3. NilPerit can repair a damaged object from any other replica, because object IDs are the same in all replicas (see 4.8).

10.4. A target MAY contain parity data (Reed–Solomon) for each pack. TBD: parity format and file names.

10.5. When a data pack is damaged, NilPerit MUST mark only the items that use objects from that pack as damaged. All other items stay available.

10.6. When caches are missing or damaged, NilPerit MUST rebuild them from data packs.

10.7. Salvage: a reader scans all readable packs (in a sealed store, with the recovery phrase or the root seed from a key slot). It rebuilds item records, content objects, journal chains, and caches as far as possible.

## 11. Retention and removal

11.1. Each source has two kinds of retention rules:

- **Snapshot retention** controls which snapshots NilPerit keeps.
- **Item retention** controls how long NilPerit keeps item versions and deleted items.

11.2. NilPerit keeps an object while any rule of any source keeps it.

11.3. NilPerit MUST NOT remove data immediately. The procedure has two steps:

1. **Condemn.** After each synchronization, NilPerit applies the retention rules. It writes a condemnation record for each expired journal chain range. A condemnation record does not remove data. NilPerit can revoke it.
2. **Sweep.**
   1. NilPerit starts from all live roots: the journal heads, and all journal entries, checkpoints, checkpoint trees, and archive trees that no active condemnation record marks.
   2. It finds all objects that these roots use. An object that no live root uses is unreachable.
   3. It removes a pack only when all objects in the pack are unreachable and the newest condemnation record that made them unreachable is older than the grace period. Orphan packs become eligible after the grace period too.
   4. It rewrites (repacks) a pack when more than a configurable part of it (default 30 %) is unreachable.

11.3.1. Journal entries, checkpoints, and trees are immutable. NilPerit cannot remove one part of them. To remove data, NilPerit uses compaction:

1. It writes a new checkpoint (or a combined delta entry) that keeps only the state that retention still needs.
2. Then it condemns the journal chain range that the new checkpoint replaces.

11.3.2. NilPerit uses compaction for both kinds of retention:

- **Snapshot retention:** snapshots are caches, so they are not roots. The new checkpoint keeps the state of the snapshots that retention keeps.
- **Item retention:** to expire item versions, the new checkpoint has a smaller archive tree without the expired versions.

11.4. A sweep MUST find live objects from the live roots, which are truth. It MUST NOT use reference counts or caches.

11.5. A sweep MUST hold the writer lock.

11.6. A sweep MUST work without the read key. In a sealed store it uses object tables, content objects, journal entries, and trees, which all have key class W. A journal has no key.

11.7. To remove old journal history, NilPerit selects a checkpoint as the new base. The archive tree of that checkpoint MUST contain each item version whose item retention has not expired, with its time first seen and time last seen. Only after that, NilPerit condemns all journal entries before that checkpoint.

11.8. When a target is full, NilPerit MUST stop synchronization of sources with the lowest priority first. It MUST NOT remove data automatically, unless the owner enabled automatic cleanup for that target.

## 12. Versions and compatibility

12.1. The store config contains one format version number.

12.2. From format version 1 on, a newer NilPerit version MUST be able to read all older format versions. It SHOULD be able to upgrade them.

12.3. An older NilPerit version that finds a newer format version MUST stop (see 9.5).

12.4. When NilPerit upgrades a store, it MUST write the reader software for the new format version in the same commit (see 7.3).

12.5. All drafts of this specification use format version 0. Until format version 1, the format can change without a change of this number. A store of an earlier draft is not readable by a later draft, and NilPerit does not migrate it.

## 13. Open items

The items below are not fixed in this draft:

- ML-KEM implementation (3.3.2.1): RustCrypto `ml-kem` has never had an independent audit; `libcrux-ml-kem` (formally verified) is the main alternative. Also whether X-Wing is a final standard, and the name of the algorithm then.
- Key slots (3.4): limits on the Argon2id parameters that a reader accepts, the normalization of a password (the draft uses the bytes as they are), the default cost that a writer chooses, and a second copy of the `keyslots` file.
- SLIP-39 shares of the root seed (3.1.5): the format of a share and the place where a person keeps it.
- Contents and names in recovery/ (7.3).
- Parity data format (10.4).
- The item stream and the object stream between tools (ADR 0020): the wire formats, and how the object stream carries condemnation records and the confirmation that a vault has stored data. They are not part of the stored format.
- The topology record in a store (the list of other places where replicas live, for recovery).
- Fields of a checkpoint other than the connector cursor and the two trees (5.5.3): for example its time, and whether it has a snapshot ID. A checkpoint that compaction writes (11.3.1) does not come from a synchronization.
- Type IDs and the field numbers of the object types other than the chunk, the content object, the object table, the item record, the delta entry, and the snapshot header: the checkpoint, the tree nodes, the condemnation record, and the index segment (schema dictionary).
- The schema dictionary itself (4.6): NilPerit generates it from the Rust types. Until then, the field tables in section 5 are the only definition.

## Appendix A. Test vectors

These vectors are not normative. An implementation can use them to check itself. Other software than NilPerit made them: a Python script with the packages `blake3` (BLAKE3), `cbor2` (CBOR), `PyNaCl` (XChaCha20-Poly1305 and Argon2id, from libsodium), and `mnemonic` (BIP39). The hash values do not come from the Rust code. All values are in hexadecimal.

The vectors A.8, A.9, A.10 and A.12 to A.14 follow the rules of this version of the specification. The Rust code still follows the earlier design, and its tests still use the earlier vectors. The vectors are therefore **pending** for the code: the code is changed to match them in the steps of the roadmap, and each step takes the vectors that it implements. A vector with a placeholder says so.

### A.1. Envelope

A.1.1. Type 5, schema 1, body `{1: 7, 2: "ab"}`:

```
a3 00 05 01 01 02 a2 01 07 02 62 61 62
```

### A.2. Hash domains

A.2.1. A hash domain uses BLAKE3 `derive_key` mode (see 3.2.5). The context string is the context string of the domain, and the key material is the input of the hash. There is no secret key. The context strings are:

| Hash domain | Context string |
|---|---|
| Object ID | `nilperit 2026-12-06 object-id` |
| Item key | `nilperit 2026-12-06 item-key` |
| Content hash | `nilperit 2026-12-06 content-hash` |
| Source ID | `nilperit 2026-12-06 source-id` |

A.2.2. The hash of the empty input and of the 5 bytes `hello` (ASCII) in each hash domain, 32 bytes:

| Hash domain | Input | Hash |
|---|---|---|
| Object ID | empty | `1e0c8fa86883419cd9a5dfb9673fc07ec154ee7b7b5a151accfa678b92b384e0` |
| Object ID | `hello` | `8cc0a6e0d898534a7dc890b80dbb4b8d000e6c2e861275e3b9237815f1314081` |
| Item key | empty | `a0b829311d1fc377aa7232d8dda711e33f835b40fd6d22bccc9e49f658d2cf5f` |
| Item key | `hello` | `0d9c9d08ed9cc16456ccf32385c5b519fa930d68122026241055fd818908d01e` |
| Content hash | empty | `9dcfd40b002f493b5312b8f44bc2ed6665a681973a89832abc42598856070767` |
| Content hash | `hello` | `4a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac` |
| Source ID | empty | `78d6d33f579173d83aa5abbc8944bc4ffed7252733499b87ed1b36870b1c9b42` |
| Source ID | `hello` | `26aa93dfbc4e1a0b6ff38d1ca5b2d4180f30eea5f34798c6b5fea2e869f32fab` |

A.2.3. The same input gives a different hash in each hash domain.

### A.3. Object IDs

A.3.1. The stored bytes are the envelope `a3 00 05 01 01 02 a0` (type 5, schema 1, empty body). The hash input is the type ID as 4 bytes (little-endian), then the stored bytes (see 4.7).

| Type ID | Stored bytes | Object ID |
|---|---|---|
| 5 | the envelope above | `da54ddc3cacee23b33274666f7e17ba9ffc6a91e440c46978073c85ec2fa0a88` |
| 1 | the envelope above | `1a7bafcc03fface7494808ce1413807557be29f302fdaac3800509e4f17496bb` |
| 1 | empty | `bc069a2b7f709b7e68e23eac0e21f00c6db625b0f49dccafd486b0b8f48e971e` |

A.3.2. The second row shows that the type ID changes the object ID for the same bytes.

### A.4. Item keys and source IDs

A.4.1. The hash input is the size of the source ID, the source ID, the size of the native ID, and the native ID. Each size is 4 bytes (little-endian) (see 5.6.5). The IDs in the table are ASCII text.

| Source ID | Native ID | Item key |
|---|---|---|
| `ab` | `c` | `9ceb898106217fd4e5170df78572c914ee21b7323e479f42769122a2ee8f8077` |
| `a` | `bc` | `b69fcdb732319ef2462f90df8b2b8896a161c3167a7e879004cf0bf06f1e2a2f` |
| `gmail` | `msg-1` | `ab51bbb13e7cd99d889acb3c5cb7b5bdf14b9d15dc2e65916f948d4ae8fa6402` |

A.4.2. The first two rows show that moving a byte from one part to the other changes the item key.

A.4.3. Source IDs. The hash input is the name as UTF-8 text (see 5.4.5.1). The source ID is the first 16 bytes of the hash.

| Name | Hash (32 bytes) | Source ID |
|---|---|---|
| `photos` | `f7a30ed6bcc5090cc87742e93cba1db9d6297dfdef2b627cde626b561b75410d` | `f7a30ed6bcc5090cc87742e93cba1db9` |
| `/home/user/Pictures` | `69cb67ae9d1a56a8e7c913b5b8a07c921c4d70647598e3830f452811f6246277` | `69cb67ae9d1a56a8e7c913b5b8a07c92` |
| `a` | `8f640346e4c0debe430b5a13147d3da096b50422a1b9832c9b1b2610b1d7646f` | `8f640346e4c0debe430b5a13147d3da0` |

### A.5. Content hash

A.5.1. The content hash of the 5 bytes `hello` (ASCII) is `4a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac`.

### A.6. Content object

A.6.1. A content object with two chunks, size 300000, and chunking profile 1. The chunk IDs are 32 bytes of `11` and 32 bytes of `22`. The content hash is 32 bytes of `33`. The stored bytes (120 bytes) are:

| Bytes | Meaning |
|---|---|
| `a3 00 02 01 01 02` | Envelope: map of 3, type 2, schema 1, key 2 (the body) |
| `a4` | Body: map of 4 |
| `01 82` | Key 1 (chunks): array of 2 |
| `58 20`, 32 bytes of `11` | First chunk ID |
| `58 20`, 32 bytes of `22` | Second chunk ID |
| `02 1a 00 04 93 e0` | Key 2 (size): 300000 |
| `03 58 20`, 32 bytes of `33` | Key 3 (content hash) |
| `04 01` | Key 4 (chunking profile): 1 |

A.6.2. The same bytes as one hexadecimal string:

```
a30002010102a401825820111111111111111111111111111111111111111111111111111111111111111158202222222222222222222222222222222222222222222222222222222222222222021a000493e003582033333333333333333333333333333333333333333333333333333333333333330401
```

A.6.3. The object ID of these stored bytes with type ID 2 is `9a7f619f4423d9d71ca862c8ffa468562c1eba20b45e8b1c70d4b285190b3ee1`.

### A.7. Compression

A.7.1. The five bytes `hello` (ASCII) as one DEFLATE stream (name "deflate"):

```
cb 48 cd c9 c9 07 00
```

A.7.2. A reader MUST decode these seven bytes to the five bytes `68 65 6c 6c 6f`. Different encoders make different streams for the same input. A reader MUST accept every valid DEFLATE stream.

### A.8. Pack with a cipher suite (sealed)

A.8.1. A sealed pack with two objects: a chunk (R, DEFLATE) and a content object (W, no compression) that lists the chunk. This is a test of the layout. The seal is a placeholder, because the vector has no X-Wing implementation. A real pack has random nonces and a seal of 1192 bytes (see 3.3.2.2). The pack of A.12 has the same objects, with the cipher suite `none`.

A.8.2. Inputs, all in hexadecimal:

| Item | Value |
|---|---|
| Writer key | The 32 bytes `20 21 ... 3f` |
| Pack key | The 32 bytes `40 41 ... 5f`. A reader that opens the seal gets this key. |
| Nonce of the chunk | 24 bytes of `01` |
| Nonce of the content object | 24 bytes of `02` |
| Nonce of the object table | 24 bytes of `03` |
| Seal (placeholder) | `de ad be ef` |

A.8.3. Derived values:

| Item | Value |
|---|---|
| Pack object key (see 3.3.3) | `80f42359c8d9d1116b328bc1ff160b156b538c8a70d97e7a172ff6e85acab695` |
| Pack table key (see 3.3.3) | `3e270c1ce6008461ef7d7d2e9e6227e2a957be88a725a489b01c102567eab5a2` |
| Chunk | The 5 bytes `hello`. Type ID 1. |
| Chunk, compressed | `cb48cdc9c90700` (see A.7.1) |
| Object ID of the chunk | `eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc985631` |
| Content hash of `hello` | `4a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac` (see A.5.1) |
| Content object (stored bytes, 82 bytes) | `a30002010102a401815820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563102050358204a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac0401` |
| Object ID of the content object | `844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1` |
| Header map | Format version 0, pack class 0, cipher suite `x-wing-draft-06+xchacha20-poly1305`, hash `blake3` |
| Associated data of the object table (BLAKE3 of the header) | `a179e2c1bd1f31aa259692970b22371e731d0f9ae635a1fb37d10ff546235321` |
| Plaintext of the object table (109 bytes) | `a30003010102a10182875820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc985631016152183e182f676465666c61746505875820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1026157186d187a646e6f6e651852` |

A.8.4. Layout of the pack (412 bytes):

| Part | Position | Size |
|---|---|---|
| Header | 0 | 62 |
| Packed object: the chunk (type 1, R, deflate) | 62 | 47 |
| Packed object: the content object (type 2, W, none) | 109 | 122 |
| Trailer: seal size, seal, packed object table | 231 | 157 |
| Footer | 388 | 24 |

A.8.5. The pack as one hexadecimal string:

```
894e504b0d0a1a0a32000000a401000200037822782d77696e672d64726166742d30362b7863686163686132302d706f6c79313330350466626c616b65330101010101010101010101010101010101010101010101014683820b6bdd17fd9092006b358bdd9a3ab816a07a0e22020202020202020202020202020202020202020202020202c5e12b97bd9e2e7d093d49457da1bc2aa7312ea0ced8495df0a5756f07c62b714de45c2e425f0b843ad8f0b8a8ea38f7e13232c2c78877bf6ee6f0a96298c366f609a7e2799e5336734a7b0e5d4d245bbebf88bdf545e076ce8919f2ac51fcc8bb9704000000deadbeef030303030303030303030303030303030303030303030303641136128a959b741d53c008590b10688e225eb8e3003e50b0655809363d467277e5f32fed62f1606b73249ba9608275c6a7e0e252b52c3bcdb28471056b63d3ecf30d89637f8759a8bbe04cab68c85427475d4d2a35bcbe40dc843f8d3eb45036b581881144c0fd989adddcc54bd233b4da085882307363d8d272a814e7000000000000009d000000000000004e504b2d454e440a
```

A.8.6. The name of this pack (the BLAKE3 hash of the 412 bytes) is `3dbf401f49e2165df8cd99893459ede15da24f0861272bcf92044f34d4353ecf`.

### A.9. Keys and the store config

A.9.1. The root seed is the 32 bytes `a0 a1 ... bf`. The recovery phrase of this root seed is (BIP39, English word list):

```
pass artist pottery enable foil fatigue pencil crystal produce grace hill garage arch sun solution note repeat saddle common install rookie gain wife theme
```

A.9.2. The keys from the root seed (see 3.2.9). The derivation of these keys is the same as in the earlier draft:

| Key | Value |
|---|---|
| Writer key | `602b54db5ed2a3c74b36a568b852de6a126d2dec9b1971ea7c1f3ec4cf422c6c` |
| Read key | `e943a3cea78674c96b2354ec08caf3064ed001589a3919e75e59a4af2a333b77` |

A.9.3. The keys from the writer key of A.9.2 (see 3.3.3, 3.3.7, and 3.3.8):

| Key | Value |
|---|---|
| Config MAC key | `b6de912a5d95d54c54ac2487914b5ab0a3976e70ea126ac390eb1e5569ee953f` |
| Snapshot header key | `6f5e6da437a1f6651279a3b50bddffada3bcfde1573ba1285b41cba6fd460f61` |
| Condemnation record key | `0a96deb444a02736cfd2c4a70e0586f1e8c11abad91b0b6ef5a193d1f3bb8777` |
| Index segment key | `0e2db11232654989fd38827244a634d1ea545f11500c7453c63419997ae7b75f` |
| Pack object key | `b51b12b1ff96580e7e9faf30f1eacfa111927612515cee94780e4d4fa8a81508` |
| Pack table key | `ddc557fb4f9ce07ae8c74f25b59982ccad494a32786ac3eb27b83fbfa59834c0` |

A.9.4. The config of a vault. The read public key is a placeholder of 32 bytes `00 01 ... 1f`, because the vector has no X-Wing implementation. A real read public key is 1216 bytes. The store ID is 16 bytes of `11`. The config sequence is 1. The chunking profiles are the two profiles of 5.2.4.

| Part | Value |
|---|---|
| The CBOR map (135 bytes) | `a701000201035011111111111111111111111111111111047822782d77696e672d64726166742d30362b7863686163686132302d706f6c79313330350566626c616b6533065820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0782850165666978656400001a00040000850265666978656400001a00200000` |
| The MAC (BLAKE3 keyed with the config MAC key, over the map) | `937cd7b64d01d20e0f91ed519a4489d91204196bda812c0bada374a695d2e883` |

A.9.5. The config file is the map followed by the MAC (167 bytes):

```
a701000201035011111111111111111111111111111111047822782d77696e672d64726166742d30362b7863686163686132302d706f6c79313330350566626c616b6533065820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0782850165666978656400001a00040000850265666978656400001a00200000937cd7b64d01d20e0f91ed519a4489d91204196bda812c0bada374a695d2e883
```

### A.10. Item record, delta entry, and snapshot header

A.10.1. The three objects of a store with one file. They use the objects of A.8: the content object of A.8.3 and its content.

| Item | Value |
|---|---|
| Source ID | 16 bytes of `22` |
| Snapshot ID | 16 bytes of `33` |
| Store ID | 16 bytes of `11` |
| Native ID | The 14 bytes of the text `docs/hello.txt`: `646f63732f68656c6c6f2e747874` |
| Item key (see 5.6.5) | `ff8c4367cd905911db9170d914a5a0b3754a663d8493ad71cf2d6385955a26f8` |
| Content object ID | `844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1` (A.8.3) |

A.10.2. The item record: title `hello.txt`, modified 1700000000000, size 5, media type `text/plain`, metadata `{"mode": 420}`, and the content object above. The stored bytes (122 bytes) are:

```
a30004010102a8015022222222222222222222222222222222024e646f63732f68656c6c6f2e747874036968656c6c6f2e747874041b0000018bcfe568000605076a746578742f706c61696e08a1646d6f64651901a409815820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed1
```

The object ID (type ID 4) is `668c714a999e827aed49d0a281e1aac1a3439c5965de0a744c3699466f90eea0`.

A.10.3. The first delta entry of the journal chain: sequence number 1, no parent, snapshot time 1700000001000, no connector cursor, one changed item (a new one), and no deleted items. The stored bytes (163 bytes) are:

```
a30005010102a60150222222222222222222222222222222220201045033333333333333333333333333333333051b0000018bcfe56be80781835820ff8c4367cd905911db9170d914a5a0b3754a663d8493ad71cf2d6385955a26f85820668c714a999e827aed49d0a281e1aac1a3439c5965de0a744c3699466f90eea0815820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed10880
```

The object ID (type ID 5) is `68b1ee66a652306537818d46674050017c389dea5e7ec06a78493c82f1d1f79d`.

A.10.4. The snapshot header of a vault: no item map root, no parent snapshot, the journal position of A.10.3 (the delta entry and sequence 1), statistics for 1 item of 5 bytes, and a copy of the essential fields of the config of A.9.4 (the keys 1, 3, 4, 5, and 6; the read public key is the same 32-byte placeholder). The stored bytes (198 bytes) are:

```
a30006010102a7015022222222222222222222222222222222025033333333333333333333333333333333031b0000018bcfe56be806582068b1ee66a652306537818d46674050017c389dea5e7ec06a78493c82f1d1f79d070108a20101020509a50100035011111111111111111111111111111111047822782d77696e672d64726166742d30362b7863686163686132302d706f6c79313330350566626c616b6533065820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

A.10.5. The file of the snapshot header in a vault (see 3.3.7.1): 24 bytes of `04` as the nonce, then the encryption with the snapshot header key of A.9.3 and empty associated data. The file (238 bytes) has the name `33333333333333333333333333333333`:

```
0404040404040404040404040404040404040404040404043fd86957fce00c0fb675d983ef209fee009fbfc3077e3f05d185b85623368b121a82fee11d28bcd7e0f51b14d7d91e8c75ecbccdfb3af3b3c9d3991fb2fc27044208ab6c81331c43332ef64313a60eb1c1103db4c0bf422ece2d92fa8ba85b0520e8762373ff5f09a1ab845e52ecd159d9d657246ecc7d4b0675cfcb851c0411c21bc2dff301e61e14cb040dbcc33ea203c57a87469bf0ccc100160191b713d73598e3d4ed6fecedf4f43e7846d1af9489577e26714b46662ca1f852040748755ef0bcc0e7bdaf510b68c68109220859bebe70fe27bb
```

### A.11. Writer lock

A.11.1. A lock file with the holder ID of 16 bytes of `55` and the heartbeat 1700000002000 (29 bytes):

```
a2015055555555555555555555555555555555021b0000018bcfe56fd0
```

A.11.2. A reader MUST decode these bytes to that holder ID and that heartbeat.

### A.12. Pack with the cipher suite `none`

A.12.1. A pack with the same two objects as A.8: the chunk (DEFLATE) and the content object (no compression). It has no keys, no nonces and no seal, so every value comes from the specification alone. The object IDs, the compressed chunk and the content object are those of A.8.3.

A.12.2. The header map has format version 0, pack class 0, cipher suite `none`, and hash `blake3`.

| Item | Value |
|---|---|
| Plaintext of the object table (104 bytes, entries of 6 items, see 6.7.3.3) | `a30003010102a10182865820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563101181f07676465666c61746505865820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed10218261852646e6f6e651852` |
| Check value of the trailer (BLAKE3 of the header followed by the plaintext of the object table, see 6.7.3.4) | `fdd57eddaae7d8527e9fd96a6c20878d79dbb1c01bc4300f480e4dfbf28f67e4` |

A.12.3. Layout of the pack (280 bytes):

| Part | Position | Size |
|---|---|---|
| Header | 0 | 31 |
| Packed object: the chunk (type 1, deflate) | 31 | 7 |
| Packed object: the content object (type 2, none) | 38 | 82 |
| Trailer: object table, check value | 120 | 136 |
| Footer | 256 | 24 |

A.12.4. The pack as one hexadecimal string:

```
894e504b0d0a1a0a13000000a40100020003646e6f6e650466626c616b6533cb48cdc9c90700a30002010102a401815820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563102050358204a78299d4c2faa8b13c997dccb26abdab9711c0c1c0a38ed991c0066fbbb81ac0401a30003010102a10182865820eb1ceee379bd9eb450f1fc36fcb3a39df0d426e93a2f01b3a0b8190cfc98563101181f07676465666c61746505865820844433e34cf4cd245beea9e39eace8d37f67f560821c3de9e5f88ca98dab6ed10218261852646e6f6e651852fdd57eddaae7d8527e9fd96a6c20878d79dbb1c01bc4300f480e4dfbf28f67e4780000000000000088000000000000004e504b2d454e440a
```

A.12.5. The name of this pack (the BLAKE3 hash of the 280 bytes) is `6f2b163edc6db0a4ce5c552734ee030ffc4ddda452b88e0201e70eb3faa73161`.

### A.13. A journal: config and snapshot header

A.13.1. The config of a journal (cipher suite `none`, no read public key). The store ID is 16 bytes of `11`. The config sequence is 1. The chunking profiles are the two profiles of 5.2.4.

| Part | Value |
|---|---|
| The CBOR map (69 bytes) | `a60100020103501111111111111111111111111111111104646e6f6e650566626c616b65330782850165666978656400001a00040000850265666978656400001a00200000` |
| The check value (BLAKE3 of the map, see 3.3.8) | `ad9859728b7af2331d064dfe70f82094b11de6b4dbad9b4b8adbffd54aed2e2c` |

A.13.1.1. The config file is the map followed by the check value (101 bytes):

```
a60100020103501111111111111111111111111111111104646e6f6e650566626c616b65330782850165666978656400001a00040000850265666978656400001a00200000ad9859728b7af2331d064dfe70f82094b11de6b4dbad9b4b8adbffd54aed2e2c
```

A.13.2. The snapshot header of a journal. It is the snapshot header of A.10.4, except that the copy of the essential fields has the keys 1, 3, 4, and 5 only, and the cipher suite is `none`. The stored bytes (132 bytes) are:

```
a30006010102a7015022222222222222222222222222222222025033333333333333333333333333333333031b0000018bcfe56be806582068b1ee66a652306537818d46674050017c389dea5e7ec06a78493c82f1d1f79d070108a20101020509a4010003501111111111111111111111111111111104646e6f6e650566626c616b6533
```

A.13.3. The file of this snapshot header (see 3.3.7.3): the stored bytes followed by their BLAKE3 hash. The file (164 bytes) has the name `33333333333333333333333333333333`:

```
a30006010102a7015022222222222222222222222222222222025033333333333333333333333333333333031b0000018bcfe56be806582068b1ee66a652306537818d46674050017c389dea5e7ec06a78493c82f1d1f79d070108a20101020509a4010003501111111111111111111111111111111104646e6f6e650566626c616b6533f91c1f8b439c5d8ba36cdcf2cca27e447fb71eb08faf2d59d4efbd4a89c55913
```

### A.14. Key slot

A.14.1. A medium with one key slot (see 3.4). The values for the cost of Argon2id are small, so that the vector runs fast. A writer MUST NOT use such small values for a real medium.

| Item | Value |
|---|---|
| Root seed | The 32 bytes `a0 a1 ... bf` (A.9.1) |
| Store ID of the medium | 16 bytes of `11` |
| Password | The text `correct horse battery staple` (ASCII, no change) |
| Argon2id | Version 0x13, memory 64 KiB, 2 passes, 1 lane, salt 16 bytes of `07`, output 32 bytes |
| Wrapping key (Argon2id output) | `31d9f908cf47730705dae46f022b85d66209be2594cecc037602d7bce32fa609` |
| Nonce | 24 bytes of `08` |
| Associated data | The store ID (16 bytes of `11`) |
| Wrapped seed (ciphertext and tag, 48 bytes) | `8afd7bf4d11a70d671d0a5b3a841ad10efab7ee945d175b6805eec2f7792d20427cffdf8027b5b405f3bdb8bfc2ac8af` |

A.14.2. The file `keyslots` (117 bytes):

```
a10181a701686172676f6e326964021840030204010550070707070707070707070707070707070658180808080808080808080808080808080808080808080808080758308afd7bf4d11a70d671d0a5b3a841ad10efab7ee945d175b6805eec2f7792d20427cffdf8027b5b405f3bdb8bfc2ac8af
```

A.14.3. A reader that opens this slot with the password MUST get the root seed of A.9.1. The Argon2id output came from libsodium (`crypto_pwhash` with `ARGON2ID13`). A second implementation of Argon2id (RFC 9106) SHOULD check it when the Rust code exists (pending).
