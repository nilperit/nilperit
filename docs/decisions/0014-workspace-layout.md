# 0014. Workspace layout and a reader-only binary

- Status: Accepted (amended by 0020)
- Date: 2026-11-21

> **Amended by ADR 0020 and ADR 0021.** The crates follow the tools: the writer is the journal, the connectors are collectors, and the vault has its own crate. A journal has no key, so the journal side must not link the crypto crate. Only the vault, the exporter and the recovery side do. The layout below is the layout of the code since the step of the roadmap that renamed the crates.

## Context

Every vault must carry a reader (see 0011). That reader should be small, static, easy to audit, and must not contain writer, network or OAuth code. The browser needs the same reader and crypto code as WebAssembly (see 0003), and in the browser all I/O (`fetch`) is asynchronous.

## Decision

A Cargo workspace with a strict one-way dependency direction:

```
nilperit-format   ─┐  object types, CBOR, hashes, the Keyring trait  (no I/O, builds for wasm32)
nilperit-crypto   ─┤  key derivation, seal/open, AEAD, Keys          (no I/O, builds for wasm32)
                   ▼
nilperit-reader ─────────► nilperit-wasm     wasm-bindgen wrapper around reader + crypto
  open, read, verify,  └──► nilperit-recover  reader-only binary (also uses the crypto crate)
  salvage; I/O behind a trait; builds for wasm32; no crypto crate
                   ▼
nilperit-journal      chunking, packs (through the PackCipher trait), commits, the sync engine
                   ▼
nilperit-collector-* one crate per source (fs, gmail, …)       no key
nilperit-target-fs   the file-system target                    no key
nilperit-vault       the sealing cipher, the credential, the vault config   (uses the crypto crate)
nilperit-exporter    (later) writes a medium                                (uses the crypto crate)
                   ▼
nilperit-node, nilperit (the program)
```

Rules:
- `nilperit-format`, `nilperit-crypto` and `nilperit-reader` build for `wasm32-unknown-unknown`.
- These three crates do not depend on network clients, OAuth crates, or a specific async runtime (such as tokio). The reader's storage trait may be async, so the browser can implement it with `fetch` and native code with the file system.
- `nilperit-reader` does not depend on `nilperit-crypto`: a vault or a medium gives it the keys through the `Keyring` trait of `nilperit-format`.
- `nilperit-journal`, the collectors and the file-system target do not depend on `nilperit-crypto`, `nilperit-vault` or the exporter. A journal has no key. The vault seals the packs that the journal's pack builder makes, through the `PackCipher` trait of `nilperit-journal`.
- `nilperit-wasm` and `nilperit-recover` depend on the reader side and on `nilperit-crypto`, never on the journal or anything above it.
- `scripts/check-layering.sh` checks these rules.

Binaries:
- `nilperit`: one executable, with a subcommand for each tool (ADR 0020).
- `nilperit-recover`: reader only (list, extract, verify, salvage).

Until the split is made (see `docs/pre-v1.md`), the full `nilperit` binary is also what the `recovery/` folder of a vault ships. The split is a requirement before format version 1.

## Consequences

- Because of the crate split, the reader-only binary and the browser module physically cannot contain writer or network code, and the journal and the collectors physically cannot contain a key.
- A small audit surface for the code that ships inside every vault.
- The reader must stay runtime-agnostic, which rules out some convenient crates.
- More crates to maintain than a single crate would need.

## Alternatives considered

- **One crate with Cargo features:** easy to get wrong; a feature can pull in a dependency unnoticed.
- **A synchronous-only reader:** simpler, but it cannot run in the browser, where I/O is async.
