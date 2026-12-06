# 0021. Encryption per target

- Status: Accepted
- Date: 2026-12-06

## Context

The first working system encrypts everything from the ground up. Every pack is sealed to the read key. Chunk IDs and object IDs are keyed hashes, so the node needs a dedup key and a writer key. In practice that makes local backups hard to use: you need keys to browse your own data on your own machine. It also treats a trusted local disk the same as a friend's server.

The better question is who can reach the data. **Encryption follows trust, not location.** Data on machines and media that the person controls is plain or password-protected. Full encryption applies only where data leaves the control of the person.

## Decision

There are three kinds of store, each with its own protection.

| Kind | Protection | Where |
|---|---|---|
| **Journal** | *Cipher suite `none`*. Integrity is still checked by hash. **Never encrypted.** For encryption at rest, a person uses full-disk encryption, or puts a vault on their own disk. | Own machines only |
| **Medium** | A password key, stretched with Argon2id. Several *key slots* (like LUKS), each with its own Argon2 parameters. The slot wraps the root seed, so the medium plus a password is full recovery. Password strength is checked (zxcvbn), and random-word passphrases are suggested. | Own removable media |
| **Vault** | A random pack key, sealed to the read public key (the hybrid X25519 and ML-KEM seal of ADR 0018), with XChaCha20-Poly1305. **Never a password slot**, because someone else's hardware could brute-force it offline. | Online storage, friends, hosted places, mobile drives, or the person's own disk when they want encryption at rest |

Consequences of this for the format:

- **Chunk IDs and object IDs become plain BLAKE3**, with no secret key. Hash domains stay separate for each kind of ID (ADR 0015), but a domain is now a fixed prefix or a fixed context string, not a derived key. The exact construction goes in `format.md`.
- **The dedup key goes away.** (The secret chunker seed was already removed earlier.)
- **Item keys and source IDs** no longer need to hide anything. A journal does not need to hide native IDs. Proposal: an item key stays a fixed-size BLAKE3 hash of the source ID and the native ID in its own hash domain. A fixed size keeps the trees compact and sorted, and a path or a message ID can be long. The item record still holds the native ID in full. What this gives up: the key in a tree says nothing readable. We prefer that to variable-length keys. The source ID stays a hash of the name, now unkeyed.
- **The cipher suite is named in each pack header.** `none` is one suite, and the sealed suite is another. Sealing becomes one implementation behind the cipher suite.
- On a medium and in a vault, IDs appear only inside the encrypted object table, so a compromised friend or S3 account learns nothing from them.
- **A vault and an exporter re-encrypt on the way out.** The object stream carries plain objects between a journal and a vault, and the vault seals them.
- **The write-only property stays for vaults.** A vault seals with the read public key and cannot read back what it stored. The sharder holds no key at all.
- **The network must be encrypted and authenticated.** Plain data flows from collector to journal to vault, so a transport with both is a requirement. The plan is QUIC through `iroh`.
- **Connection secrets** (OAuth tokens, API keys, passwords of a source) are in no store of any kind: not a journal, not a vault, not a medium.

**Accepted risk.** A journal holds history that the source may have deleted (old mail, old versions), and it may combine several sources. Anyone who gets the machine gets all of it in plain form. The machine that runs a journal should use full-disk encryption. We do not add a mechanism against this, because encrypting a journal would bring back the key problem that this decision removes.

## Consequences

- A person can browse and restore a journal with no key and no tool beyond NilPerit.
- The format gets simpler for the common case: no keys on the path from source to journal.
- Deduplication works across all stores with no secret. An attacker who holds a plain copy can test for known files, but a plain copy already contains them. In a vault the attacker cannot see IDs or sizes of chunks.
- Passwords on media are only as strong as the person's password. The Argon2 parameters, the check of strength and the slot format are new and need review before format version 1 (`docs/pre-v1.md`).
- ADR 0004 loses its dedup key and its node credential. The key class of an object (R or W) now matters only inside sealed packs.
- There are two ways to protect data on the person's own disk: a medium (password) or a vault (read key). That is a choice, and it needs a clear explanation in the user interface.

## Alternatives considered

- **Encrypt everything (the current state).** One simple model, with no unprotected data. It gives up easy local use and makes every tool hold secrets.
- **Optional encryption inside one vault format.** One store kind with a switch. It keeps one name, but every reader and writer must handle the "maybe encrypted" case everywhere, and a mistake in the setting silently writes plain data to a remote place. Three named kinds make that mistake hard.
- **Keep the keyed IDs and the dedup key on the journal.** It keeps friends from testing for known files in a plain copy, but a journal is never given to friends, and the key would again be needed to read the local data.
