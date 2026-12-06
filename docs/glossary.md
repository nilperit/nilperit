# Glossary

This glossary defines the technical names that NilPerit uses. All other documents use these names with these meanings only.

Status: **Draft**. The glossary describes the toolbox architecture (ADR 0020) and encryption per target (ADR 0021). `format.md` and `overview.md` follow it. The code still uses the older terms until it is changed (see `roadmap.md`).

## Conventions

- Each term has one meaning. Do not use a different word for the same thing.
- A term in *italics* in a definition has its own entry in this glossary.
- Use "size" for a number of bytes: the size of an object, a pack, or a chunk. Use "length" only in CBOR terms, for example "indefinite-length".
- "Medium" is a term with a fixed meaning (see *Medium*). Do not use it for "storage in general". Use *store* or *target* instead.

## Terms

**Acknowledgement**
The message that goes upstream in a pipeline when a tool has made data safe. A *journal* sends one to a *collector* after it has committed the data. A *vault* sends one to a *journal* after it has stored the data. A tool advances its position or marks data as done only after it receives the acknowledgement.

**AEAD tag**
The authentication value that XChaCha20-Poly1305 adds to each encrypted *object* in a *sealed pack*. A reader rejects the object when the AEAD tag is not correct.

**Archive map**
A *cache* that shows each *item* version that a *source* ever had and that *item retention* still keeps. For each version, it records when NilPerit saw it first and when it saw it last. NilPerit makes it from the newest *archive tree* and the *delta entries* after it.

**Archive tree**
A tree in a *checkpoint* that contains all *item* versions that do not exist at that time but that *item retention* still keeps (old versions and deleted items), with the time first seen and the time last seen. An archive tree is *truth*.

**Associated data**
Data that an AEAD algorithm authenticates but does not encrypt. For a *packed object* in a *sealed pack*, the associated data is the *object ID* and the type ID. If the associated data is not correct, the *AEAD tag* is not correct.

**Body**
The CBOR map in an *envelope* that contains the fields of an *object*. The keys are unsigned integers.

**Bundled reader**
The reader software that a *store* contains. It lets a person read the store without network access and without other software. See *nilperit-recover*.

**Cache**
Data that NilPerit can make again from the *truth*. When a cache is missing or damaged, NilPerit rebuilds it. Examples: the *index*, *item maps*, *archive maps*, *snapshot headers*.

**Check value**
A BLAKE3 hash that ends a *pack* with *cipher suite `none`*, a *store config* of a *journal*, and a file outside packs in a journal. A reader uses it to find damage. It does not find an attacker, because anyone can compute it.

**Checkpoint**
A *journal entry* that contains the complete state of a *source* at one time: a *checkpoint tree*, an *archive tree*, and the *connector cursor* of that state. A checkpoint does not depend on journal entries before it.

**Checkpoint tree**
A tree in a *checkpoint* that contains all *items* that exist at that time. A checkpoint tree is *truth*.

**Chunk**
A part of the bytes of a *content*. NilPerit cuts content into chunks with content-defined chunking. Each chunk has a *chunk ID*.

**Chunk ID**
The *object ID* of a *chunk*. Identical plaintext always gives the same chunk ID, in every *store*.

**Chunking profile**
A set of chunker settings: algorithm, minimum size, average size, and maximum size. The *store config* contains a table of chunking profiles. Each *content object* records the profile that NilPerit used for it.

**Cipher suite**
The named set of algorithms that protects the *objects* of one *pack*: the AEAD algorithm and the key encapsulation, or the name `none`. A pack names its cipher suite in the *pack header*. A reader rejects a pack with a cipher suite that it does not know. See *cipher suite `none`* and *sealed pack*.

**Cipher suite `none`**
The cipher suite that does not encrypt. The *objects* of the pack are stored as they are. There is no *pack key*, no nonce and no *AEAD tag*. The *object ID* and the name of the pack still let a reader check integrity by hash. A *journal* always uses `none`.

**Collector**
The *tool* that gets data from one *source*. It can sync the current state of the source to a *mirror*, and it can send *items* as an *item stream* to a *journal*. The file-system collector only streams, because a mirror of local files has no use. A collector has the credentials of its source and no other key. It advances its *connector cursor* only after a *journal* sends an *acknowledgement*.

**Commit**
The step that makes new data part of a *store*. A commit is complete when NilPerit has written the *snapshot header*.

**Compaction**
The way NilPerit removes history. *Journal entries* and trees are immutable, so NilPerit writes a new *checkpoint* (or a combined *delta entry*) that keeps only what retention still needs, and then condemns the *journal chain* range that it replaces.

**Compression algorithm**
The algorithm that a writer used to compress an *object* before encryption (if any), as a name in the *object table*. The name "none" means that the writer did not compress the object.

**Condemnation record**
A record that marks a range of *journal entries* for removal, after *compaction* has replaced it. A condemnation record does not remove data. NilPerit can revoke it until a *sweep* runs.

**Config sequence**
A number in the *store config*. It is 1 when NilPerit creates the store and grows by 1 with each change. A reader uses the valid copy of the store config with the highest config sequence.

**Connector**
The code in a *collector* that talks to one kind of external service or local system, for example Gmail or a local folder.

**Connector cursor**
A value from an external service that marks how far a *connector* has read the changes of that service, for example a Gmail history ID. NilPerit stores it in each *delta entry* and in each *checkpoint*. A *collector* continues from the cursor of the *journal head*.

**Content**
The bytes of one stored thing, for example one raw email message or one file.

**Content object**
An *object* that describes one *content*: the ordered list of *chunk IDs*, the total size, a hash of the full content, and the *chunking profile*.

**Context string**
The fixed string that BLAKE3 uses to separate one *hash domain* or one key derivation from another. Each hash domain and each derived key has its own context string.

**Data pack**
A *pack* that contains *truth*: *chunks*, *content objects*, *item records*, *journal entries*, and the nodes of *checkpoint trees* and *archive trees*.

**Delta entry**
A *journal entry* that contains only the changes since the previous journal entry of the same *source*.

**Envelope**
The outer CBOR map of an *object*. It has the object type, the schema version, and the *body*.

**Exporter**
The *tool* that takes the data of a *journal* or a *vault* and writes it to a *medium*. It re-encrypts the data on the way out. It holds the password key of the medium.

**Fork**
Two *journal entries* with the same parent, where each entry is named by an authenticated *snapshot header* or is an ancestor of such an entry. A fork can only come from two writers or from damage. An *orphan* with the same parent as a committed entry is not a fork.

**Generation marker**
The small file that a *collector* writes into a *mirror* when a sync is complete. A *journal* reads a mirror only up to the newest generation marker, so it never takes in a half-written mirror.

**Grace period**
The time that must pass after a *condemnation record* or after the creation of an *orphan* before a *sweep* can remove the data.

**Hash domain**
One kind of hash: *object ID*, *item key*, content hash, or *source ID*. Each hash domain has its own *context string*. A hash of one hash domain never equals a hash of another. A hash domain uses no secret key.

**Heartbeat**
The time that the holder of the *writer lock* writes into the lock to show that it is alive. It is the time of the clock of the holder.

**Holder ID**
16 random bytes that a writer makes each time that it takes the *writer lock*. They tell the holder from every other holder, also from another run of the same *tool*.

**Index**
A *cache* that gives the location of each object: *pack*, offset, and *packed size*.

**Item**
One thing from a *source*, for example one email message or one file.

**Item key**
The hash of the source ID and the native ID of an *item* in the hash domain for item keys, for example for a Gmail message ID or a file path. It has a fixed size, so it can sort a *tree*.

**Item map**
A *cache* that shows all *items* of a *source* at one *snapshot*. It is a sorted, content-addressed tree. NilPerit makes it from a *checkpoint tree* and the *delta entries* after it.

**Item record**
An *object* that describes one *item*: common fields (title, timestamps, size, media type), source-specific metadata, references to its *content objects*, the source ID, and the native ID.

**Item retention**
The rules that control how long NilPerit keeps *item* versions and deleted items.

**Item stream**
The protocol between a *collector* and a *journal*. It carries *items*: the bytes of each item and the metadata of its *source*. It works in one process and over a network. *Acknowledgements* flow back on it.

**Journal**
The *tool* and the *store* for plain history and deduplication. A journal chunks *items*, records changes and deletions, and keeps versions. It writes *packs* to disk, and it can send objects to a *vault* as an *object stream*. A journal uses the *cipher suite `none`*, holds no key, and is never encrypted. It runs only on machines that the person controls. See also *journal chain*.

**Journal chain**
The append-only chain of *journal entries* of one *source*. The journal chain is *truth*. (Older documents call it "the journal".)

**Journal entry**
One immutable record in a *journal chain*: a *delta entry* or a *checkpoint*.

**Journal head**
The newest committed *journal entry* of a *source*: the entry that the newest authenticated *snapshot header* names. The newest snapshot header is the one with the highest *sequence number* in its *journal position*. A new journal entry uses the journal head as its parent.

**Journal position**
The ID and *sequence number* of a *journal entry*. A *snapshot header* records the journal position of the *journal head* after that *snapshot*.

**Key (recovery carrier)**
Whatever holds the secret that decrypts a *vault* or a *medium*: the *recovery phrase* on paper, *SLIP-39* shares, or a *medium* that carries the *root seed* wrapped in a *key slot*. A person keeps keys in several physical places. In this glossary "key" alone means a cryptographic key, and "*key (recovery carrier)*" means this.

**Key class**
The class of key that encrypts an *object* in a *sealed pack*. Class R: only the *read key* can open the object (*chunks*, *item records*). Class W: the *writer key* opens the object, so the *vault* and the owner can read it (the *object table* and the bookkeeping of the vault). A pack with *cipher suite `none`* has no key class.

**Key slot**
One entry in the header of a *medium*. It holds the *root seed*, wrapped with a key that comes from one password, stretched with Argon2id. It records its own Argon2 parameters. A medium has several key slots, so that more than one password can open it (like LUKS). A *vault* never has a key slot.

**Medium**
A copy of data on a removable device (for example a USB stick), protected by a password through *key slots*. A person with the medium and one password can recover everything on it. "Medium" does not mean any storage: see *store* and *target*.

**Metadata pack**
A *pack* that contains *caches*, for example *item map* nodes, *archive map* nodes, and copies of *item records*.

**Mirror**
A readable folder tree that a *collector* syncs from its *source*, for example one `.eml` file per message. A mirror shows the current state only. Source metadata that does not fit in the files (labels, thread IDs, native IDs) goes in sidecar files or a manifest, so that a person can restore the data into the service. A collector writes each file atomically and ends a sync with a *generation marker*.

**Native ID**
The ID that a *source* gives to an *item*, as a byte string. Examples: a Gmail message ID, or the path of a file relative to the selected folder. NilPerit makes the *item key* from the source ID and the native ID.

**nilperit-recover**
The reader-only program. It can list, extract, verify, and salvage data. It cannot write to a *store*.

**Node**
A machine, or a process on it, that runs one or more *tools*.

**Object**
One encoded unit of data in a *store*, for example a *chunk*, a *content object*, an *item record*, a *journal entry*, or a tree node. Each object has an *object ID* and an object type. In a *sealed pack* it also has a *key class*.

**Object ID**
The hash of the *stored bytes* of an *object* in the *hash domain* for object IDs, with the object type in front of the bytes. It is a plain BLAKE3 hash with no secret key. The same object has the same object ID in all *replicas* and in all *stores*.

**Object stream**
The protocol between *tools* that pass stored data on: *journal* to *vault*, *vault* to *sharder*, and from either to an *exporter*. It carries *chunks*, *journal entries* and *packs*. It works in one process and over a network. *Acknowledgements* flow back on it.

**Object table**
The list in the trailer of a *pack* that gives, for each *object* in the pack, its *object ID*, object type, *key class* (in a *sealed pack*), offset, *packed size*, *compression algorithm*, and *unpacked size*. In a sealed pack, the object table has *key class* W.

**Orphan**
A file that is not part of a completed *commit*, for example a *pack* from an interrupted synchronization. An orphan is not an error.

**Pack**
An immutable file that contains many *objects*. The *cipher suite* in its header says how the objects are protected. The name of a pack is the hash of its bytes. See *data pack* and *metadata pack*.

**Pack footer**
The last 24 bytes of a *pack*. It gives the position and the size of the *pack trailer* and ends with a fixed end marker.

**Pack header**
The start of a *pack*: fixed magic bytes, a size, and a CBOR map with the format version, the pack class, the *cipher suite*, and the hash name.

**Pack key**
A random key for the *key class* R *objects* in one *sealed pack*. NilPerit *seals* the pack key to the *read key*. A pack with *cipher suite `none`* has no pack key.

**Pack trailer**
The part of a *pack* after the body. It contains the sealed *pack key* (only when the pack is a *sealed pack* with R *objects*) and the *object table*.

**Packed object**
The bytes that an *object* uses in the body of a *pack*. In a *sealed pack*: a random nonce, the encrypted bytes (after compression), and the *AEAD tag*. In a pack with *cipher suite `none`*: the bytes after compression, with no nonce and no tag.

**Packed size**
The size of the *packed object*.

**Parity data**
Optional Reed–Solomon recovery data for a *pack*. With parity data, NilPerit can repair some damage to the pack without another copy.

**Priority**
A number that a person gives to a *source*. Priority controls the order of synchronization, *replica* synchronization, and cleanup under storage pressure.

**Read key**
The X-Wing key pair (a hybrid of X25519 and ML-KEM-768) that opens *objects* of *key class* R. NilPerit derives it from the *root seed*. Only the owner has the private part. A *vault* holds only the public part.

**Recovery phrase**
The *root seed*, written as 24 words. It is one kind of *key (recovery carrier)*. With the recovery phrase and one copy of a *vault*, a person can recover all data in that copy.

**Replica**
A copy of a *store*, or of a part of a store, on a *target*.

**Root seed**
32 random bytes that NilPerit makes when a person creates the keys of a *vault* or a *medium*. NilPerit derives all keys from the root seed. A *journal* does not need one.

**Salvage**
A recovery procedure that scans all readable *packs* and rebuilds as much data as possible without *caches*.

**Scrub**
A procedure that reads stored data and checks its integrity.

**Seal**
To encrypt a key so that only the holder of a private key can open it. NilPerit seals each *pack key* to the public part of the *read key* with X-Wing, a hybrid key encapsulation (X25519 and ML-KEM-768).

**Sealed pack**
A *pack* with a *cipher suite* other than `none`. Its *objects* are encrypted. The *pack key* is *sealed* to the *read key*. A *vault* stores only sealed packs.

**Sequence number**
The position of a *journal entry* in its *journal chain*: the sequence number of its parent plus one.

**Sharder**
The *tool* that takes one complete *vault* as its basis and spreads its *sealed packs* over several partial remote vaults, with erasure coding (k of n). It keeps the partial vaults in sync with the basis. It holds no key: it sees only opaque sealed packs.

**SLIP-39**
A standard that splits a secret into shares, so that a set of k of n shares can make the secret again. NilPerit plans to use it to split the *root seed* into *keys (recovery carriers)*. The details are open (`pre-v1.md`).

**Snapshot**
The state of one *source* at one point in time.

**Snapshot header**
A small *cache* object that points to the *item map* of a *snapshot* and records the *journal position* of the *journal head*. NilPerit writes it last during a *commit*. In a *vault* it has *key class* W.

**Snapshot ID**
The identifier of one *snapshot*: 16 random bytes that the writer makes for each snapshot. The name of the file of a *snapshot header* is the snapshot ID in hexadecimal.

**Snapshot retention**
The rules that control which *snapshots* NilPerit keeps.

**Source**
One *connector* account with one selection, for example "Gmail, label Banking". Each source has its own *journal chain*, *snapshots*, retention rules (*snapshot retention* and *item retention*), and *priority*.

**Source ID**
16 bytes that NilPerit derives from the name of a *source*, with a hash in the *hash domain* for source IDs. The same name always gives the same source ID. They are in *item records*, *journal entries*, and *snapshot headers*.

**Store**
A place where NilPerit data lives, in one of three kinds: a *journal*, a *vault*, or a *medium*. Each kind has its own protection (ADR 0021). "Store" is the general word that "vault" used to be.

**Store config**
The object at the root of a *store* that contains the format version, the *store ID*, the *cipher suite*, the hash name, the table of *chunking profiles*, and, in a sealed store, the public part of the *read key*. A *check value* or a MAC follows it.

**Store ID**
16 random bytes in the *store config*. They tell the *replicas* of one store apart from other stores.

**Stored bytes**
The bytes of an *object* that NilPerit hashes. For an enveloped object, they are the encoded *envelope*, exactly as a writer wrote it. For a raw object (a *chunk*), they are the plaintext before compression. NilPerit computes the *object ID* from the stored bytes and never from a new encoding.

**Sweep**
A procedure that removes *packs* whose *objects* no live root uses any more, after the *grace period*. Live roots are the *journal heads*, and all *journal entries*, *checkpoints*, *checkpoint trees*, and *archive trees* that no active *condemnation record* marks. *Snapshots* are not roots, because they are *caches*.

**Target**
A storage location for a *store* or a *replica*, for example a local disk, a USB stick, or a remote server.

**Tool**
One component of NilPerit with one job: a *collector*, a *journal*, a *vault*, an *exporter*, a *sharder*, or a *key* tool. The `nilperit` program has a subcommand for each tool. Tools pass data to each other in a pipeline (ADR 0020).

**Tree**
A sorted, content-addressed tree of *objects* (a prolly tree). Trees share all unchanged subtrees. *Checkpoint trees*, *archive trees*, *item maps*, and *archive maps* are trees.

**Truth**
Immutable data that NilPerit cannot make again from other data in the *store*: *chunks*, *content objects*, *item records*, *journal entries*, *checkpoint trees*, and *archive trees*.

**Unpacked size**
The size of the *stored bytes* of an *object*: the size before compression.

**Vault**
The *tool* and the *store* for sealed storage on a *target* that the person may not control: online storage, the system of a friend, a mobile drive. A vault receives *objects* as an *object stream* and stores them in *sealed packs*. It holds the public part of the *read key* and a *writer key* for its own bookkeeping. It never has a *key slot*. A vault holds *journal entries* as well as *chunks*, so a person can rebuild a *journal* from it. See also *write-only vault*. ("Vault" no longer means the whole store of an installation.)

**Writer key**
A symmetric key that opens *objects* of *key class* W. A *vault* uses it for the objects that it must read again, for example the *object table* and its own bookkeeping. NilPerit derives it from the *root seed*.

**Writer lock**
The file `locks/writer` of a *store*. A writer must hold it to write. It contains the *holder ID* and a *heartbeat*. A writer can take a lock whose heartbeat is older than the staleness limit. There is one writing process for each store at a time.

**Write-only vault**
A *vault* that can add data but cannot read back what it stored. It seals with the public part of the *read key*, and it never has the private part.
