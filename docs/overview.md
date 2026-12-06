# How the NilPerit format fits together

> **Not normative.** This is an informal explainer for humans. The rules are in [format.md](format.md). If the two disagree, format.md is right and this document has a bug. Keep this document in sync when the format changes.

This page explains what NilPerit stores, where it stores it, and how history builds up over time. It uses the terms from the [glossary](glossary.md).

## Three kinds of store

NilPerit is a toolbox (ADR 0020), and **encryption follows trust, not location** (ADR 0021). Data goes through a chain of tools and is kept in one of three kinds of **store**. All three use the same packs and objects. They differ in how the packs are protected.

| Store | Where | Protection | Keys |
|---|---|---|---|
| **Journal** | Your own machine | None (cipher suite `none`). Integrity by hash. Never encrypted. | None. You can browse it with no key. |
| **Medium** | A USB stick of your own | Sealed packs. A password opens a **key slot** that holds the root seed. | The password, or the recovery phrase |
| **Vault** | Online storage, a friend, a mobile drive | Sealed packs. **Never** a password slot. | The recovery phrase, or other copies of the seed |

```mermaid
flowchart LR
    SRC["Source<br/>(Gmail, folder)"] --> COL["Collector"]
    COL -- "item stream" --> J["Journal<br/>plain"]
    J -- "object stream" --> V["Vault<br/>sealed"]
    J -- "object stream" --> X["Exporter"] --> M["Medium<br/>password"]
    V -- "object stream" --> SH["Sharder"] --> RV["Partial remote vaults"]
```

- A journal keeps history in plain form, so the machine that runs it should use full-disk encryption: it holds old versions and deleted items.
- The vault and the exporter **seal on the way out**. A vault seals with the *public* read key, so it can add data but cannot read back what it stored. The sharder holds no key at all.
- A **key** (the recovery phrase on paper, SLIP-39 shares, or a medium that carries the wrapped seed) is what recovers a vault or a medium.
- Acknowledgements go **upstream**: a collector moves on only after the journal has committed, and the journal marks data as vaulted only after the vault confirms.

The rest of this page describes what is inside any store. Where the text says "sealed", it means a vault or a medium. A journal skips that part.

## The two questions to ask about any object

Almost everything NilPerit stores is an **object**. The exceptions are the plaintext files of a store: the config, the copy of the specification, the schema, the recovery software, and the lock file. For every object, two questions matter:

1. **Is it truth or cache?**
   - **Truth** cannot be recreated. Losing it loses data.
   - A **cache** can be rebuilt from the truth. Losing it costs time, never data.
2. **Who can open it?** In a sealed store this is its **key class**. A journal has no key classes, because nothing in it is encrypted.
   - **R**: only the owner's read key. Used for the data itself and anything that describes it.
   - **W**: the writer key, so both the vault and the owner. Used for the structure the vault must read back: lists of IDs, trees, the journal chain.

| Object | Truth or cache | Key class | What it holds |
|---|---|---|---|
| Chunk | Truth | R | A piece of the actual bytes |
| Content object | Truth | W | The ordered list of chunk IDs for one content |
| Item record | Truth | R | Title, timestamps, labels, native ID, references to content |
| Journal entry (delta or checkpoint) | Truth | W | What changed in a sync, or the full state |
| Checkpoint tree, archive tree | Truth | W | The full state at a checkpoint |
| Item map, archive map | Cache | W | A fast view of one snapshot or of the archive |
| Snapshot header | Cache | W | Entry point for one snapshot; marks the journal head |
| Index | Cache | W | Where each object is: pack, offset, packed size |

The pattern in a sealed store: **anything sensitive is R** (bytes, names, subjects, labels), and **the vault only ever sees opaque IDs and structure** (W). A vault can add data and clean up, but it cannot read the data back. The place that stores the packs (a bucket, a friend's disk) has no key at all.

## The object model

From a snapshot down to the bytes, and the journal next to it:

```mermaid
flowchart TB
    subgraph journal["Journal chain (one per source)"]
        direction TB
        CT["Checkpoint tree<br/>truth · W · what exists"]
        AT["Archive tree<br/>truth · W · deleted, still kept"]
        DE["Delta entries<br/>truth · W · changes per sync"]
    end

    SH["Snapshot header<br/>cache · W · commit marker"]
    IM["Item map<br/>cache · W · one snapshot"]
    IR["Item record<br/>truth · R · titles, labels"]
    CO["Content object<br/>truth · W · list of chunks"]
    CH["Chunks<br/>truth · R · the actual bytes"]

    SH --> IM --> IR --> CO --> CH
    journal -. rebuilds .-> IM
    journal -. rebuilds .-> SH

    classDef truth fill:#E1F5EE,stroke:#0F6E56,color:#085041
    classDef cache fill:#F1EFE8,stroke:#5F5E5A,color:#444441
    class CT,AT,DE,IR,CO,CH truth
    class SH,IM cache
```

- An **item** (one email, one file) is described by one **item record**. The item record points to one or more **content objects**; for Gmail, that is the raw RFC 822 message.
- A **content object** lists the **chunks** of that content in order. Identical chunks are stored once, whichever item or source they come from.
- **Item maps** and **snapshot headers** are only shortcuts. The real history is in the **journal chain**.

## Where it sits on disk

```
store/
  config-a, config-b  plaintext, with a MAC or a check value   two copies: format version, store ID, cipher suite, hash, read public key (sealed only), chunking profiles
  FORMAT.md         plaintext               copy of format.md
  schema/           plaintext               CDDL schema dictionary
  recovery/         plaintext               bundled reader software
  packs/ab/ab12…    plain or sealed         data packs (truth) and metadata packs (cache)
  index/            W, or plain             index segments (cache)
  snapshots/        W, or plain             snapshot headers (cache)
  condemned/        W, or plain             condemnation records
  locks/            plaintext               writer lock
  keyslots          plaintext               medium only: the key slots
```

"Plain" is a journal: the files have a hash as a check value, and nothing is encrypted. "W" is a vault or a medium.

- The **plaintext** files contain no data of the owner. They exist so that a reader can find out what it is looking at before it has any keys, and so a store can be read without NilPerit.
- **Data packs** hold the truth. An item record usually sits in the same data pack as its chunks, so a damaged pack only affects the items inside it.
- **Metadata packs** hold caches, including copies of item records, so a half-synced replica can still list everything and show what is missing.
- **Condemnation records** are not truth. If they are lost, nothing gets deleted until retention runs again and writes new ones. That is the safe direction.

### Inside one pack

```mermaid
flowchart LR
    H["Header<br/>magic, version, pack class, cipher suite, hash"] --> B["Body<br/>packed objects, R and W mixed, no gaps"] --> T["Trailer<br/>sealed pack key + object table"] --> F["Footer<br/>24 bytes: where the trailer is"]
```

- The header names the **cipher suite**. With `none` the objects are stored as they are: there is no pack key, no nonce and no tag, and the trailer ends with a hash that finds damage.
- In a sealed pack the **pack key** opens the R objects. It is sealed to the read key with a hybrid post-quantum KEM, so only the owner can open it.
- The **object table** (W) lists every object in the pack: object ID, type, key class, offset, packed size, compression, unpacked size. In a sealed pack a vault reads it to rebuild the index and to clean up, without ever opening an R object.
- A writer can **compress** an object before it encrypts it (or stores it). The object table names the algorithm (for example `none` or `deflate`) and the unpacked size, so a reader can undo it and check the result. Object IDs never depend on compression.
- A reader finds everything from the **end of the file**: the footer says where the trailer is, and the trailer holds the object table. With the table, it fetches single objects by byte range, which suits a browser.
- The **name of a pack** is the hash of the whole file. Anyone can detect a damaged pack without keys.
- The **pack is the unit of damage**. If the trailer is damaged, that pack cannot be read, and NilPerit repairs it from another replica or from parity data. Other packs are not affected.

## IDs and hash domains

Every object has an **object ID**: a plain BLAKE3 hash of its type and its stored bytes. It uses no secret key, and it does not depend on the random encryption nonce, on compression or on the cipher suite. So the same object has the same ID in every replica and in every store. That is what makes deduplication, copying between stores, and repair from another copy work.

NilPerit makes four kinds of hash, each in its own **hash domain**. A domain is a fixed context string that BLAKE3 mixes into the hash:

| Hash domain | Hashes | Used for |
|---|---|---|
| Object ID | type ID + stored bytes | Identifying every object |
| Item key | source ID + native ID | Fixed-size keys in the trees |
| Content hash | the full plaintext of a content | Checking a whole file after reassembly |
| Source ID | the name of a source | Finding the journal chain of a source again, without any stored state |

Because the contexts differ, a value of one kind can never equal a value of another kind, whatever the input. Nobody keeps these hashes secret. In a sealed store they sit inside the encrypted object table and the W objects, so a place that only stores the packs learns nothing from them.

Two rules keep IDs stable forever:

- **Deterministic CBOR.** The same object always encodes to the same bytes, and a reader rejects anything else.
- **No re-encoding.** NilPerit hashes and copies the stored bytes exactly as written, never a fresh encoding.

## What happens during a sync

```mermaid
flowchart TB
    S["Connector fetches changes<br/>since the last cursor"] --> C["Content is cut into chunks<br/>new chunks only are written"]
    C --> O["Content object and item record<br/>written next to the chunks"]
    O --> J["Delta entry<br/>added, changed, deleted items"]
    J --> M["Metadata packs and index<br/>caches updated"]
    M --> H["Snapshot header written<br/>this is the commit"]
```

- Each step writes files under a temporary name, syncs them to disk, and then renames them. The snapshot header comes **last**: until it exists, the sync has not happened.
- A crash at any earlier point leaves only **orphans**: harmless files that the next run either reuses or cleans up later.
- During a long first sync, NilPerit commits at intervals, so a crash only loses the last few minutes of work.

## How history builds up

Each journal entry in a journal chain points to its parent. Arrows point back in time.

```mermaid
flowchart RL
    E5["E5 · head"] --> E4 --> C3["C3 · checkpoint"] --> E2 --> E1 --> C0["C0 · checkpoint"]
    SH["Snapshot header"] --> E5
    O["E5 · orphan<br/>never committed"] -.-> E4

    classDef truth fill:#E1F5EE,stroke:#0F6E56,color:#085041
    classDef cp fill:#E1F5EE,stroke:#0F6E56,color:#085041,stroke-width:2px
    classDef cache fill:#F1EFE8,stroke:#5F5E5A,color:#444441
    classDef orphan fill:none,stroke:#888780,stroke-dasharray:4 3,color:#5F5E5A
    class E5,E4,E2,E1 truth
    class C3,C0 cp
    class SH cache
    class O orphan
```

1. **Every sync adds a delta entry** (E1, E2, …) with only the changes.
2. **Every so often, a checkpoint** (C0, C3) records the complete state:
   - the **connector cursor**, so the next sync continues from here and does not read the whole source again;
   - the **checkpoint tree**: every item that exists at that moment;
   - the **archive tree**: every item version that is gone but still within its retention, with when it was first and last seen.
3. **The current state is the newest checkpoint plus the deltas after it**: here C3 + E4 + E5. NilPerit never needs to replay further back. The connector cursor to continue from is the one in the head (E5).
4. **The snapshot header marks the head.** Newest means the highest sequence number, not the latest clock time.
5. **A crash leaves an orphan.** An entry that was written but never committed is ignored; the next sync builds on the real head. This is not an error and not a fork. A **fork** is only two *committed* entries with the same parent, which can only come from two writers or from damage. NilPerit reports a fork and never resolves it on its own.

Checkpoints are cheap. The trees share every unchanged branch with the previous checkpoint, like Git trees, so a mailbox of 100,000 messages with 50 changes writes only a few dozen small nodes.

## How data is removed

Nothing is deleted immediately, and nothing is deleted because the source deleted it. Only retention removes data, in three steps:

1. **Compaction.** Journal entries and trees cannot change, so NilPerit writes a new checkpoint that keeps only what retention still wants. For example, the new archive tree leaves out item versions whose retention has expired.
2. **Condemn.** The journal range before that checkpoint is marked for removal. This can still be undone.
3. **Sweep.** Later, NilPerit walks everything reachable from the live journal chains and removes packs whose objects are all unreachable and have been condemned for longer than the grace period. Packs that are mostly unreachable are rewritten.

The sweep works from the truth, never from counters, so a failure at any point can only leave extra data behind. It can never remove data that is still in use. And it needs no read key: everything it walks is W in a sealed store, and plain in a journal.

## Where to go next

- [format.md](format.md): the normative rules, with test vectors.
- [glossary.md](glossary.md): every term, one meaning each.
- [decisions/](decisions/): why each part works the way it does.
