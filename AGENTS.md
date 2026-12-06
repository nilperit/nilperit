# AGENTS.md

Instructions for AI coding agents (and a quick orientation for humans) working on NilPerit.

## What this project is

NilPerit is a personal backup system: a toolbox of separate tools that pull data from cloud services and local sources into versioned, deduplicated stores that the user controls (ADR 0020). The tools are the collector, the journal, the vault, the exporter, the sharder and the key tool. Encryption follows trust, not location (ADR 0021): a journal on the user's own machine is plain, a medium is protected by a password, and a vault, which may sit on a system that the user does not control, is sealed. Status: pre-alpha. The format is a draft (format version 0) and changes freely until format version 1, with no migration and no compatibility code.

NilPerit is in the middle of a pivot from one encrypted node to this toolbox. `docs/roadmap.md` lists the steps. `docs/format.md`, `docs/overview.md` and the code are changed to match in separate pull requests. Until a step is done, they still describe the earlier design, and the glossary and the ADRs 0020 and 0021 win.

## Read these first

1. [`docs/format.md`](docs/format.md) — the normative vault format. It is the source of truth for how data is stored.
2. [`docs/glossary.md`](docs/glossary.md) — every technical term. Use these terms with these meanings only.
3. [`docs/overview.md`](docs/overview.md) — an informal explainer with diagrams. Not normative, but it must match `format.md`.
4. [`docs/decisions/`](docs/decisions/) — architecture decision records: why things are the way they are.
5. [`docs/pre-v1.md`](docs/pre-v1.md) — what must be decided or checked before format version 1. Add an item there when you park a decision or find a gap that you do not fix now.
6. [`docs/roadmap.md`](docs/roadmap.md) — what we build next and in which order, and what the first working system leaves out.

If the code and `format.md` disagree, stop and ask. Do not silently follow either one. The exception is a difference that the roadmap lists as a step of the pivot that is not done yet.

## Non-negotiable principles

- **Nothing is lost.** No code path may remove stored data except retention via condemn → sweep (ADR 0010).
- **Truth vs cache.** Only chunks, content objects, item records, journal entries, checkpoint trees and archive trees are truth. Everything else must be rebuildable from them (ADR 0007).
- **Stable object IDs.** An object ID is a plain BLAKE3 hash of the stored bytes, with the object type in front and domain separation between kinds of hash. It uses no secret key (ADR 0021). Never decode and re-encode a stored object to hash or copy it (format.md §4.7–4.9).
- **Damage stays local.** Never design a structure where one damaged file makes unrelated data unreadable.
- **The write-only vault.** A vault seals with the public part of the read key and cannot read back what it stored. Code that runs in a vault, a collector, a journal or a sharder must never require the private part of the read key (ADR 0004, ADR 0021). The sharder holds no key at all.
- **Encryption follows trust.** A journal is never encrypted: it uses cipher suite `none` and runs only on machines that the user controls. A vault never has a password key slot. Only a medium has key slots (ADR 0021).
- **No connection secrets in any store.** OAuth tokens, API keys and passwords of a source stay with the collector. Never write them to a journal, a vault or a medium (ADR 0004, ADR 0021). The writer key of a vault stays out of every vault as well.
- **Deterministic encoding.** Objects that are hashed must always encode to the same bytes (ADR 0006).
- **Readers read every older format version.** From format version 1 on, never break reading of an existing format version (ADR 0011). Format version 0 is a draft and breaks freely, with no migration.

## Design preferences

These are the choices that the maintainers made again and again. Follow them when a detail is open, and say what your choice gives up.

- **Strict and simple.** A reader rejects a whole pack or object whose schema version, algorithm name or compression name it does not know. Do not add partial recovery of data from mixed versions: the newer reader is in the vault (ADR 0011). Ignoring unknown fields is resilience, not a compatibility mechanism.
- **One source of truth.** Do not store data that follows from other data, because the two can disagree. Example: a delta entry has no "added" list, because "new" follows from the state before it (ADR 0019).
- **Writer policy is not format.** The format records what a writer did, not how it decides. Example: which objects to compress and with what (ADR 0016).
- **Names carry no information.** IDs and file names are random. Put information in a name only when it has a function (ADR 0019).
- **Write accepted risks down.** Record them in an ADR or in `docs/pre-v1.md`. Do not add mechanisms against threats that the maintainers judged unlikely.

## Workspace layout

Strict one-way dependencies (ADR 0014, ADR 0020):

```
nilperit-format, nilperit-crypto   (no I/O; must build for wasm32)
        ▼
nilperit-reader ──────────► nilperit-wasm, nilperit-recover
(I/O behind a trait; must build for wasm32)   (these two also use nilperit-crypto)
        ▼
nilperit-journal
        ▼
nilperit-collector-*, nilperit-target-fs, nilperit-vault, nilperit-exporter (later)
        ▼
nilperit-node (later), nilperit (the program)
```

- `nilperit-crypto` is used only by the vault, the exporter (later) and the reader-only side (`nilperit-recover`, `nilperit-wasm`, later). The journal, the collectors and the file-system target must not link it or the vault (`scripts/check-layering.sh` checks this): a journal has no key. The vault seals the packs of the journal's pack builder through the `PackCipher` trait. The reader reaches the keys through the `Keyring` trait of `nilperit-format`, which `nilperit-crypto` implements, and with `none` built in. It must not link `nilperit-crypto` itself (`scripts/check-layering.sh` checks this). All hashes of the format use no key (`nilperit_format::hash`), so a journal needs no keyring: the reader opens it with `NoKeys`.
- `nilperit-fuzz` (the checks for the mutation tests and the fuzzers) is above the journal. Nothing that ships may depend on it.
- Never add a dependency that points "upward" (for example reader → writer).
- `nilperit-format`, `nilperit-crypto` and `nilperit-reader` must build for `wasm32-unknown-unknown`.
- `nilperit-format`, `nilperit-crypto` and `nilperit-reader` must not depend on network clients, OAuth crates or a specific async runtime (such as tokio). Async traits are allowed in the reader, so the browser can use async `fetch` behind the storage trait.
- `nilperit-wasm` and `nilperit-recover` depend on the reader side and on `nilperit-crypto`, never on the journal or any other writing crate.

## Code conventions

- Rust stable, pinned in `rust-toolchain.toml`. Format with `cargo fmt`; `cargo clippy` must pass without warnings.
- `nilperit-format`, `nilperit-crypto` and `nilperit-reader` read bytes that are not trusted. They deny `unwrap`, `expect`, indexing, slicing and `panic!` outside tests (`#![deny(...)]` in `lib.rs`). Return an error. Use `#[allow]` with a reason only where the site cannot fail.
- No `unsafe` unless there is no alternative; every `unsafe` block needs a `// SAFETY:` comment.
- Never log, print or include in error messages: keys, the recovery phrase or plaintext content. Never put item titles or file names in logs or in error values: they leave the machine in log files, mail and support bundles. The command-line program may show them as its direct output to the person at the terminal: always for `ls`, and with `-v` for `sync` and `restore`. A line of progress is not direct output: a scheduled run writes it to a log. It has numbers and fixed words only.
- Use widely used, well-reviewed crypto crates (RustCrypto, `blake3`). Check the audit status of a crate before it handles key material, and record it in the pull request (current known status: `docs/decisions/0012-post-quantum-hybrid.md`). Never implement cryptographic primitives yourself.
- Add tests with every change. For format code, add round-trip and test-vector tests. Code that reads bytes that are not trusted (a decoder, a parser of a file of a vault) gets a check in `crates/fuzz` and a fuzz target in `fuzz/` (see `fuzz/README.md`), and an input that a fuzzer found goes to `crates/fuzz/regressions/`.
- Tests run on Linux, Windows and macOS (CI). A test must not assume the separator of a path of the system (a native ID and a path of the vault always use `/`), a name that every file system accepts (Windows has other rules, and macOS refuses a name that is not valid UTF-8), or Unix permission bits. Put what is only true on Unix behind `#[cfg(unix)]`, and what is not true on macOS behind `#[cfg(not(target_os = "macos"))]`.
- Make a test vector with an implementation other than the one under test (for example a Python script), so that it checks the specification and not only the code. Keep each vector of Appendix A of `docs/format.md` in a file in `crates/fuzz/vectors/`; the test `format_vectors` checks that the document and the files are the same, and tests of the code read the files.

## Documentation conventions

- `docs/format.md` and `docs/glossary.md` are written in loose ASD-STE100 Simplified Technical English with RFC 2119 keywords: short sentences, one statement per sentence, active voice, consistent terms.
- ADRs are plain English. Until format version 1, ADRs may be corrected in place. From format version 1 on, do not rewrite an accepted ADR; add a new one that supersedes it.
- A change to the format updates `format.md` in the same pull request, and updates `docs/overview.md` when the change affects anything the overview explains.
- `docs/overview.md` is plain English and not normative. When it and `format.md` disagree, `format.md` wins and the overview gets fixed.
- A new term goes into the glossary before it is used elsewhere.
- Use American English spelling in all documents and code comments.

## Git and pull requests

- Never push to `main`. Work on a branch and open a pull request; `main` only accepts squash merges.
- Pull request titles follow Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`, `ci:`). The title becomes the commit message on `main`.
- Keep pull requests small and focused on one change.
- Update a branch with a rebase onto `main`, and push it with `git push --force-with-lease`. Do not merge `main` into a branch. Ask first if someone else may have the branch checked out.
- Before you open a pull request, run what CI runs: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo check --locked --target wasm32-unknown-unknown -p nilperit-format -p nilperit-crypto -p nilperit-reader`, `scripts/check-layering.sh`, and `cargo deny check`.

## Security rules for CI and dependencies

- GitHub Actions: pin every action to a full commit SHA; set explicit `permissions:` per workflow (read-only by default); never use `pull_request_target` with a checkout of PR code; never put `${{ github.event.* }}` directly in a `run:` script — pass it through an environment variable.
- Never add self-hosted runners.
- Never commit secrets, OAuth client secrets or tokens. Local configuration stays out of the repository.
- Frontend (when it exists): minimal dependencies, `npm ci --ignore-scripts`, a strict Content Security Policy. The frontend never handles keys or storage logic.
- Prefer few, well-maintained dependencies. Justify each new one in the pull request.
