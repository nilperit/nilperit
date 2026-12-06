# Roadmap

> **Not normative.** This is a working plan and it changes. The rules are in [format.md](format.md). What must be settled before the format is frozen is in [pre-v1.md](pre-v1.md). The reasons for the design are in [ADR 0020](decisions/0020-nilperit-is-a-toolbox.md) (the toolbox) and [ADR 0021](decisions/0021-encryption-per-target.md) (encryption per target).

## Where we are

Pre-alpha. NilPerit is in the middle of a pivot: from one encrypted node to a toolbox of separate tools, with encryption that follows trust and not location.

- **The earlier design is tagged `v0-encrypted-poc`.** It is the last state before the pivot. Every pack is sealed to the read key, chunk and object IDs are keyed hashes, and the node holds a dedup key and a writer key. It works: `nilperit init`, `sync`, `ls` and `restore` take a folder into a vault on disk and back out. It is kept for reference.
- **The documents describe the new design.** The glossary, ADR 0020 and 0021, `format.md` (with new test vectors), `overview.md` and `pre-v1.md` are done. The vectors of Appendix A are files in `crates/fuzz/vectors/`, and the test `format_vectors` keeps them the same as the document.
- **Step 3 is done:** `nilperit init` makes a journal (no phrase, no root seed, no credential), and `sync`, `ls` and `restore` need no key, no prompt and no environment. The options are `--journal`. The credential file, the phrase handling and `rpassword` are gone from the command-line program. The writer engine takes an optional credential: a journal needs none, and the sealing code (and its `Credential`) stays in the writer until step 4 moves it to the vault crate.
- **Step 2 is done:** object IDs, item keys, content hashes and source IDs are plain BLAKE3 with the new context strings (`nilperit_format::hash`), and the dedup key and its domain keys are gone from the crypto crate, the writer, the credential file and the command-line program. The reader needs no keyring for a journal (`Store::open_journal`, `NoKeys`). The packs A.8 and A.12 and the hash vectors A.2 to A.6 are adopted. The credential file has a new version (`nilperit-credential 2`, no dedup line).
- **Step 1.3 is done:** the reader no longer links `nilperit-crypto`. It uses the `Keyring` trait of `nilperit-format` (open the table, the objects and the snapshot header file, check a config MAC, make object IDs and item keys, hash a content), and `nilperit_crypto::Keys` implements it. `Store::open` takes any keyring. Until step 2 the keyring still makes the object IDs, so a journal needs keys (the dedup key) to be read.
- **Step 1.2 is done:** the store config has the cipher suite and the new key numbers (the code still calls it the store config), a journal writes a config with a check value and plain snapshot header files, and the reader and the writer work on a journal (the sync engine writes plain packs). The config and the snapshot header vectors (A.9, A.10, A.13) are adopted from `crates/fuzz/vectors/`. A journal still needs the dedup key for the object IDs until step 2.
- **Step 1.1 of the code plan is done:** a pack names its cipher suite, and the format, reader, writer and fuzz crates read and write a pack with `none`. The tests use interim vectors (the objects of A.8 with the new header and keyed IDs) until step 2.
- **Step 4 is done:** the crates are `nilperit-journal` (it was the writer), `nilperit-collector-fs` (it was the folder connector), and the new `nilperit-vault`. The journal, the collector and the file-system target do not link `nilperit-crypto`, and `scripts/check-layering.sh` checks it. The pack builder has a `PackCipher` trait: `Plain` is the cipher of a journal, and `nilperit-vault` has the cipher that seals. The vault crate also has the credential, `create_vault` and the sealed snapshot header file. The types that named a store with the word vault are renamed: `StoreConfig`, `StoreEssentials`, `StoreId`, `StoreError`, `Store` (the reader handle), and the field `SnapshotHeader::store`. The object stream from a journal to a vault is still to come.
- **Step 5 is done:** the connector trait of the sync engine is the item stream: the trait `ItemStream` (the collector end), with `Changes`, `SourceItem` and the new `Acknowledgement`. The journal sends an acknowledgement after every commit and at the end of every run, and a collector moves its own state only on one. The folder collector is `FolderCollector`. The stream runs in one process; the wire format is not done (`pre-v1.md`). Tests: the acknowledgements of a run with several commits, a run with nothing to commit, an acknowledgement that the collector refuses, and a collector with a log of events that is stopped at every write of the target (nothing is lost, and what the journal held is not stored again).
- **The resident journal is started (without Docker):** `nilperit run --config <file>` (or the file that `NILPERIT_CONFIG` names, for a container; the option is stronger) runs for a long time and backs up the sources of a TOML file into a journal, each after its interval (`--once` runs each one time, for cron or a timer). One source at a time, the writer lock for each run, a failed run is logged and tried again, the first signal finishes the current run and stops, and the second stops at once. The log has times, fixed words and numbers, and no names. There is no async runtime yet: the file system never waits, so a loop with a wait that a signal ends is enough. The runtime comes with the network (item stream between processes, `iroh`). The Docker image is postponed.
- **What is left in the code:** the engine of a vault (the object stream, the "vaulted" mark, and the sweep), and the old word "journal" for the journal chain in the code (the format says *journal chain*). The fuzz crate and the command-line program are above everything and may link the crypto crate (the program does so only in its tests).
- **There are no real vaults, only test vaults.** The format is draft version 0 and breaks freely: no migration and no compatibility code.

## The code plan: from the node to the toolbox

A planned demolition, in small pull requests, with the tests green at every step. When something clearly does not fit the new model, delete it and do not bend it. Each step is its own pull request or a short series of them. After each step the four commands (`init`, `sync`, `ls`, `restore`) still work on a folder and a journal.

For each step: the **ADRs** that change (they get corrected in place until format version 1), the **format.md sections** that the code now follows, and the **vectors** (files in `crates/fuzz/vectors/`) that tests of the code start to read. Every step that decodes bytes also updates the checks and seeds in `crates/fuzz` and the targets in `fuzz/`, and an input that a fuzzer finds goes to `crates/fuzz/regressions/`.

### Step 1. The cipher suite in the pack header

`none` is the default and the first implementation. Sealing becomes one implementation behind the cipher suite.

1. **The pack with `none`.** The pack header names the cipher suite and the hash (keys 3 and 4). A pack with `none` has no nonce, tag, pack key or key class, and its trailer is the object table and a check value. The format crate, the pack builder and the pack reader get both shapes. The sealed shape stays as it is.
2. **The store config and the files outside packs.** The config gets the field `cipher suite` and the new key numbers, with a MAC (sealed) or a check value (`none`). Snapshot headers get the `store` map (field 9). A journal writes plain files with check values.
3. **The suite behind a trait.** The trait lives in `nilperit-format` (it has no I/O): it opens and seals the bytes of a packed object, and the seal of a pack key. `nilperit-crypto` implements the sealed suite. `nilperit-reader` depends on the trait and on `none` only, so it no longer links `nilperit-crypto`. `nilperit-recover` and `nilperit-wasm` will give the sealed suite to the reader. Until the vault crate exists (step 4), `nilperit-cli` and the writer give the sealed suite where they still need it.

- **ADRs:** 0008, 0016, 0017 and 0018 (cipher suite, the layout of both packs), 0014 (the reader no longer links the crypto crate).
- **format.md:** 3.3.1 to 3.3.8, 5.9, 6.3, 6.7, 7.2 and 7.4.
- **Vectors:** A.8 and A.12 need both this step and step 2 (their object IDs are plain), so they are adopted at the end of step 2. Here the tests build packs by hand and round-trip them, with the checks of the structure. A.9.4, A.9.5, A.10.4, A.10.5, A.13.1 to A.13.3 (the config and the snapshot header files) are adopted in this step.

### Step 2. Plain BLAKE3 IDs

Drop the dedup key and the keyed IDs.

- The four hash domains become BLAKE3 `derive_key` with the new context strings. Object IDs, chunk IDs, item keys, content hashes and source IDs use them. `nilperit-crypto` loses the dedup key and the domain keys. The writer no longer needs a dedup key.
- Item keys stay a fixed-size hash of the source ID and the native ID (ADR 0021). Source IDs stay a hash of the name.
- Pending in step 1: the packs of A.8 and A.12 are now adopted, and the old constants in the crypto and writer tests are replaced by the vector files.

- **ADRs:** 0015 (rewrite in place), 0004 and 0018 (the dedup key goes), 0005 and 0006 (wording).
- **format.md:** 3.2.3 to 3.2.10, 4.7 to 4.9, 5.1.2, 5.3, 5.4.5.1, 5.6.5.
- **Vectors:** A.2 to A.6, A.8, A.10.1 to A.10.3, A.12.

### Step 3. Move the keys out of the journal path

- `nilperit init` makes a journal: a store config with `none`, no recovery phrase, no root seed, no credential. `sync` needs no key. `ls` and `restore` need no key and no prompt.
- **Delete** the node credential file and its code (`credential` and `secret_file` in the command-line program; the writer keeps its `Credential` for sealing until step 4 moves that to the vault crate). The handling of the recovery phrase (`phrase`, the prompt with `rpassword`) leaves the commands. It comes back in the vault, the exporter and `nilperit-recover`. `rpassword` leaves the dependencies until then (and the list of audits in `pre-v1.md`).
- The writer lock and the other files stay as they are.

- **ADRs:** 0004 and 0018 (the key hierarchy now serves the vault and the medium), 0011 (the reader that a journal carries needs no key).
- **format.md:** 3.1, 3.2.4, 7.4.1.
- **Vectors:** A.9.1 to A.9.3 stay in the crypto tests (the keys still derive from the root seed, for the vault). No new vector.

### Step 4. Rename and split the crates to match the tools

- `nilperit-writer` becomes `nilperit-journal`. `nilperit-connector-*` becomes `nilperit-collector-*`. A new `nilperit-vault` sits on top of `nilperit-crypto` and the journal's pack code, and owns the sealing writer and the store config with the read public key. A later `nilperit-exporter` joins it. `nilperit-target-fs` keeps its name.
- The new direction: `nilperit-format` ← `nilperit-reader` ← `nilperit-journal` ← collectors, vault and exporter. `nilperit-crypto` is used only by the vault, the exporter, `nilperit-recover` and `nilperit-wasm`. `nilperit-format`, `nilperit-crypto` and `nilperit-reader` still build for `wasm32-unknown-unknown`.
- `scripts/check-layering.sh` gets the new names and two new rules: the journal and the collectors must not depend on `nilperit-crypto`, and the reader side must not depend on the journal or on anything above it.
- Rewrite ADR 0014 and the layout in `AGENTS.md` for the final names.

- **ADRs:** 0014 (rewrite), 0020.
- **format.md:** none.
- **Vectors:** none. This is a rename and a move.

### Step 5. The item stream between the folder collector and the journal

- Introduce the **item-stream trait**: a collector gives items (the bytes and the metadata of the source) to a journal, and the journal sends acknowledgements back. The first implementation runs in one process. It replaces the connector trait of the sync engine.
- A collector moves its connector cursor only after the journal has committed (the acknowledgement). A test crashes the chain at each step and checks that nothing is lost and nothing is taken twice.
- The wire format is not part of this step (`pre-v1.md`).

- **ADRs:** 0020 (the stream and the acknowledgement), 0009 (a source and its collector).
- **format.md:** none. The streams are not stored. 5.5.5.1 (the cursor) is the rule that the acknowledgement keeps.
- **Vectors:** none.

## After the code plan: version 1 work, in this order

1. **The journal as a resident process, with a Docker image.** A scheduler, a configuration of the sources, the writer lock, and an image to run it on a server. The process is done (`nilperit run`, see "Where we are"). Still to do: the Docker image, a heartbeat or status for a supervisor (probes), a reload of the configuration, a run that a stop can cancel (a container gets 30 s between SIGTERM and SIGKILL by default), and the real async runtime when the network comes (the tools so far need only a small `block_on`).
2. **The item stream between a separate collector and a journal.** Two processes on one machine first (a local socket), with the authentication of a collector. Registration and revocation need the design in `pre-v1.md`.
3. **The Gmail collector.** OAuth tokens stay with the collector and never go into a store. It syncs to a *mirror* (one `.eml` file per message, the metadata in sidecar files or a manifest, atomic writes, a generation marker), and it streams items to the journal. The history ID is the connector cursor. A streaming-only mode serves very large sources.
4. **The exporter and the medium (USB).** Key slots with Argon2id, a check of the strength of a password, a medium that carries the seed, and `restore` from a medium. The same sealed packs as a vault.
5. **The vault (sealed).** First a local folder, then S3. The object stream from a journal to a vault, the vault seals on the way out, and it confirms to the journal that data is stored (the "vaulted" mark). Retention and sweep across a journal and a vault.
6. **Network transport (`iroh`).** QUIC, encrypted and authenticated, for the item stream and the object stream. It replaces the local transports. Check the audit status of the crates first.
7. **The sharder.** One complete vault as its basis, erasure coding k of n over partial remote vaults, kept in sync, with no key.
8. **Recovery discovery.** The topology record in every vault, network identities that derive from the seed, a rendezvous key on the BitTorrent Mainline DHT (`pkarr`), physical media, and an optional hosted directory that is never the only path.
9. **The GUI orchestrator and the tray (menu bar) app.** It configures and runs the tools, with presets such as "this PC", "home server" and "friend box". The tools stay usable from the command line without it.

### Alongside, not in a fixed order

- Checkpoints, trees, and item maps, so that large stores open fast.
- Retention, condemn, and sweep (the first system never deletes anything).
- The browser reader (WebAssembly) and the reader-only recovery binary, with the split that `pre-v1.md` requires.
- Parity data, scrub, and repair from replicas.
- Restoring an older version, and the sources in the store (`pre-v1.md`).
- SLIP-39 shares of the root seed.
- Everything in [pre-v1.md](pre-v1.md), before format version 1.

## The first working system (done, earlier design)

The goal was four commands: `nilperit init`, `nilperit sync <folder>`, `nilperit ls`, and `nilperit restore`. A local folder goes into a store and comes back out. It is done and tagged as `v0-encrypted-poc`. The parts that are still true for the journal are kept here as a reference for the command-line program.

- **What it left out on purpose:** checkpoints, trees, item maps and index segments (they are caches); retention, condemn and sweep; parity data, replicas, scrub and repair; the browser reader and the reader-only binary; restoring an older version; sources in the store; Gmail and other cloud collectors.
- **Crates.** `nilperit-cli` (the binary `nilperit`), `nilperit-target-fs` (the file-system target), `nilperit-collector-fs` (the folder connector, a collector from step 4 on). One binary: `nilperit` is also what `recovery/` ships, for now. The split is a requirement before version 1 (`pre-v1.md`).
- **No async runtime.** The file-system target never waits, so the program needs only a small `block_on`. The resident journal (version 1 work, item 1) needs a real runtime.
- **Connection secrets** of a source (later: OAuth tokens) stay with the collector and never go into a store (ADR 0004, ADR 0021).
- **Source identity.** A source ID is a hash of a source name in the hash domain `source-id`. The name is the canonical folder path, and `--name` overrides it, so that a moved folder can keep its journal chain. The program keeps no state.
- **Arguments.** `clap` with `default-features = false` and the features `std`, `help`, `usage`, `error-context` and `derive`. Parsing lives in one module that returns a typed command.
- **Commands.** `init <journal>`, `sync <folder> --journal <journal> [--name <name>] [--follow-symlinks]`, `ls --journal <journal>`, `restore --journal <journal> <destination>`.
- **Output.** `sync` and `restore` print counts. `-v` adds the names of the items that could not be read. `ls` always shows names. A line of progress has numbers and fixed words only, never a name.
- **Progress.** A command that takes time says what it does on the error output, so that the output stays the result. On a terminal it is one line that is redrawn. When the error output is not a terminal, it is a new line every 30 seconds. The sync engine reports through a callback and knows nothing about terminals.
- **Exit codes.** 0 for success, 1 for an error, 2 for arguments that are not valid, and 3 for a run that finished but could not read some items.
- **`restore` is safe.** It never overwrites a file, and it rejects a native ID with `..`, an absolute path or an empty part, so that a damaged or hostile store cannot write outside the destination.
