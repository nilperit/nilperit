//! The journal: chunking, packs, commits, and the engine that takes the items of a collector
//! into a journal (plain history, ADR 0020).
//!
//! Layering (ADR 0014, ADR 0020): may depend on the reader side. Nothing on the reader side
//! may depend on this crate. The crate does not link the crypto crate: a journal has no key.
//! The vault crate seals packs with the same builder, through the [`PackCipher`] trait.

pub mod chunking;
pub mod commit;
pub mod item_stream;
pub mod journal_init;
pub mod lock;
pub mod pack_builder;
pub mod progress;
pub mod sync;
pub mod target;
#[cfg(test)]
mod test_util;

pub use commit::{CommitError, commit, plain_header_file};
pub use item_stream::{Acknowledgement, Changes, ItemStream, OpenContent, SourceItem, StreamError};
pub use journal_init::{InitError, check_empty, create_journal, create_store};
pub use lock::{LockError, WriterLock};
pub use pack_builder::{BuildError, BuiltPack, PackBuilder, PackCipher, Plain};
pub use progress::{Counts, Progress};
pub use sync::{
    FailedItem, SyncError, SyncOptions, SyncReport, source_id, sync, sync_with_progress,
};
pub use target::WriteTarget;
