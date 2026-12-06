//! Opens a vault, reads it, verifies it and salvages it.
//!
//! Layering (ADR 0014): all access to the target goes through a trait, so the browser
//! can use `fetch` and native code can use the file system. Builds for
//! `wasm32-unknown-unknown`. No network clients, no OAuth crates, no specific
//! async runtime. Must never depend on `nilperit-journal`.
//!
//! This crate is `no_std` (with `alloc`), like the format and crypto crates.

#![no_std]
// These crates read bytes that are not trusted. A panic there is a bug: the reader must give an
// error (AGENTS.md, "Damage stays local"). A site that cannot fail gets an `#[allow]` with the
// reason.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

extern crate alloc;

pub mod content;
pub mod index;
pub mod journal;
pub mod layout;
pub mod memory_target;
pub mod no_keys;
pub mod pack;
pub mod snapshot;
pub mod store;
pub mod target;
#[cfg(test)]
mod test_util;

pub use content::ContentError;
pub use index::PackIndex;
pub use journal::{ItemState, JournalError, SourceState};
pub use memory_target::MemoryTarget;
pub use no_keys::NoKeys;
pub use pack::{ObjectReadError, Pack, PackOpenError};
pub use snapshot::{SnapshotRejected, Snapshots};
pub use store::{Store, StoreError};
pub use target::{Target, TargetError};
