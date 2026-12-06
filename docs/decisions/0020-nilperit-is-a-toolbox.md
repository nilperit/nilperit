# 0020. NilPerit is a toolbox

- Status: Accepted
- Date: 2026-12-06

## Context

The first working system is one program that does everything: a node reads a source, chunks, encrypts, and writes a vault. That design has three problems.

- A person who backs up to a disk on their own machine still needs keys to browse their own data. A trusted local disk is treated like a friend's server.
- The jobs are different in kind. Fetching from Gmail needs OAuth tokens. Keeping history needs no secret at all. Storing data on someone else's machine needs encryption. Spreading data over several remote places needs no key. One process that does all of this holds every secret at once.
- The people who use NilPerit are not all the same. A person with one PC, a person with a home server, and a person who stores a copy at a friend's house want different chains of the same parts.

The format is draft version 0. There are no real vaults, only test vaults, so we can change the design without a migration.

## Decision

NilPerit becomes **a toolbox of separate tools**, chained into a pipeline. There is one executable, `nilperit`, with a subcommand for each tool, plus the separate reader-only `nilperit-recover` (ADR 0014).

| Tool | Job | Keys it holds |
|---|---|---|
| **Collector** | Gets data from a source. Syncs the current state to disk as a *mirror* (a readable folder tree, for example one `.eml` file per message), and/or streams *items* to a journal. The file-system collector only streams. | The credentials of its source only |
| **Journal** | Plain history and deduplication. Chunks items, records changes and deletions, keeps versions. Writes packs to disk and/or sends objects to a vault. Its format is the vault format with *cipher suite `none`*. | None |
| **Vault** | Receives objects and stores them *sealed*, on a place that may be unsafe. Holds journal entries as well as chunks, so history can be rebuilt from it. | The read *public* key, and a writer key for its own bookkeeping |
| **Exporter** | Takes the data of a journal or a vault and writes it to a password-protected *medium*. | The password key of the medium |
| **Sharder** | Takes one complete vault as its basis and spreads its sealed packs over several partial remote vaults (erasure coding, k of n), kept in sync. | None |
| **Key** | The things that hold the decryption secret: a paper recovery phrase, SLIP-39 shares, or a medium that carries the wrapped seed. Kept in several physical places. | The seed |

Terms: a **medium** is a password-protected data copy. A **key** is whatever holds the decryption secret. **"Vault" no longer means the whole store.** It means the sealed store only. The general word for a journal, a vault or a medium is **store**.

The pipeline follows these rules:

- **Two stream protocols.** An *item stream* goes from collector to journal: the bytes of a file and the metadata of its source. An *object stream* goes from journal to vault, from vault to sharder, and from either to an exporter: chunks, journal entries and packs. Both must work inside one process (one-process pipelines, tests) and over a network later.
- **Acknowledgements flow upstream.** A collector advances its connector cursor only after the journal has committed. A journal marks data "vaulted" only after the vault confirms. A crash in the middle of a chain must never lose data silently.
- **Every layer works in reverse.** Recovery goes vault, then journal, then mirror, with the same tools.
- **One writing process per store** at a time.
- **Mirror rules.** A collector writes each file atomically, and it writes a *generation marker* when a sync is complete, so that a journal never takes in a half-written mirror. Source metadata (Gmail labels, thread IDs, native IDs) goes in sidecar files or in a manifest, so that restoring into the service stays possible. A very large source can run in streaming-only mode, without a mirror.
- **The sharder starts from one complete vault.** Feeding a sharder straight from a journal may come later.
- **A GUI orchestrator is a later layer.** It configures and runs the tools under the hood, with presets such as "this PC", "home server" and "friend box". It is out of scope for now. Every tool must work from the command line without it.

Direction for later work (not decided in detail): recovery needs to find the remotes without one central service. The ideas are a topology record in every vault, network identities that derive from the seed with a rendezvous key on the BitTorrent Mainline DHT (`pkarr`), physical media, and an optional hosted directory that is never the only path. These go in `docs/pre-v1.md`.

## Consequences

- Each secret lives in the one tool that needs it. A journal holds none. A compromised collector exposes one source account and not the vault.
- A person on one PC can browse and restore a journal with no key.
- More moving parts: two stream protocols, acknowledgement across process boundaries, and several processes to run. A one-process pipeline keeps this simple for the common case.
- The crates are renamed and split to match the tools (see `docs/roadmap.md`). ADR 0014 gets a new dependency direction.
- A tool that sees plain data (a journal) needs a trusted machine and a protected channel to the next tool (ADR 0021).
- Retention and sweep (ADR 0010) now cross tools: the journal knows what is live, and the vault holds the packs. Who decides what a vault may remove is open (`docs/pre-v1.md`).

## Alternatives considered

- **A monolithic node (the current design).** Simplest to run, and it works. It gives up the separation of secrets and the choice of protection per place, and it makes a plain local copy impossible.
- **A vault process that owns storage and receives sealed packs from collectors** (an earlier idea of 2026-12-05). The collector would build and seal all packs, and a keyless storage process would only keep them. It keeps plain data off the network, but it makes every collector hold the read public key and do the chunking and sealing, and it gives a local copy nothing. We replaced it with a plain journal in the middle: the journal chunks, and the vault only seals and stores.
- **A set of services with a central orchestrator from the start.** More flexible, but it needs a daemon and a wire protocol before anything works. Command-line tools that work alone come first.
