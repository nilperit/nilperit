//! The vault: sealed packs for a store on a target that the owner may not control
//! (ADR 0020, ADR 0021).
//!
//! A vault holds the public part of the read key and a writer key. It seals what it stores and
//! cannot read back the R objects (ADR 0004). This crate has the parts that need the crypto
//! crate: the credential, the cipher that seals the objects of a pack, the config of a vault,
//! and the file of a sealed snapshot header. The packs, the commit and the stores come from
//! `nilperit-journal`. The object stream from a journal to a vault is later work (see
//! `docs/roadmap.md`).
//!
//! Layering (ADR 0014, ADR 0020): this is the crate that links `nilperit-crypto` on the
//! writing side. The journal and the collectors must not.

mod cipher;
mod create;
mod credential;
mod header;
#[cfg(test)]
mod test_util;

pub use cipher::SealedCipher;
pub use create::create_vault;
pub use credential::Credential;
pub use header::{HeaderError, sealed_header_file};
