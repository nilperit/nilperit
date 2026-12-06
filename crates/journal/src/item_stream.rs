//! The item stream: the interface between a collector and the journal (ADR 0020).
//!
//! The collector end of the stream, [`ItemStream`], gives the items of a source: their bytes and
//! their metadata. It does not know about chunks, packs or stores. The journal (the sync engine)
//! does the rest (format.md section 5). The journal sends an [`Acknowledgement`] back after each
//! commit, so that a collector that keeps state moves it only when the data is safe.
//!
//! In this step the stream runs inside one process, as a trait. The wire format for a network
//! comes later (`docs/pre-v1.md`).

use std::fmt;
use std::io::{self, Read};

/// A way to open the content of an item. Nothing is read before the engine calls
/// it, so a listing of a large source does not hold the content in memory.
///
/// The kind of the error matters. `io::ErrorKind::NotFound` (when the content is
/// opened or read) says that the item no longer exists at the source, for example
/// a file that was deleted after the listing. The engine then drops the item: it is
/// not reported, and with a complete list it counts as deleted. Every other error
/// says that the item exists and cannot be read now. The engine reports it, and the
/// vault keeps the last version that it has, so a source that is not reachable for a
/// moment (a disk that is not mounted) does not delete anything.
pub type OpenContent = Box<dyn FnOnce() -> io::Result<Box<dyn Read>>>;

/// One item of a source, as the collector reports it.
///
/// The fields are those of an item record (format.md 5.4).
pub struct SourceItem {
    /// The ID that the source gives to the item (format.md 5.4.5.2). It has at
    /// least 1 byte. For a folder it is the path relative to the folder.
    pub native_id: Vec<u8>,
    /// A name to show. It can be empty.
    pub title: String,
    /// The time of the last change at the source, in milliseconds.
    pub modified: Option<i64>,
    /// The time of creation at the source, in milliseconds.
    pub created: Option<i64>,
    /// The media type, for example `text/plain`.
    pub media_type: Option<String>,
    /// How many bytes the content has, when the source knows it before the content is
    /// read. It is only a hint, for the progress of a run: the engine counts the bytes
    /// that it reads, and the item record has that size.
    pub size: Option<u64>,
    /// Metadata that only the connector understands: one CBOR item, already
    /// encoded as deterministic CBOR (format.md 5.4.1.3).
    pub metadata: Option<Vec<u8>>,
    /// The content objects of the item, in the order that the connector chooses.
    /// An item without content has none.
    pub contents: Vec<OpenContent>,
}

/// What a collector reports for one run.
pub struct Changes {
    /// `true` when `items` is every item that the source has. The engine then
    /// finds the deleted items itself: they are the items of the vault that are
    /// not in the list. `false` when `items` are only the items that are new or
    /// changed since the cursor, and `deleted` lists the others.
    pub complete: bool,
    /// The items. A native ID occurs once.
    pub items: Vec<SourceItem>,
    /// The native IDs of the items that the source no longer has. Only for a list
    /// that is not complete.
    pub deleted: Vec<Vec<u8>>,
    /// The connector cursor after this run (format.md 5.5.2). The next run gets it
    /// back. A source that has none gives `None`.
    pub cursor: Option<Vec<u8>>,
}

/// The item stream failed.
#[derive(Debug)]
pub enum StreamError {
    /// The source cannot be reached or does not answer, or the collector cannot take an
    /// acknowledgement. The text says why. It MUST NOT contain file names, titles, keys or
    /// content (AGENTS.md).
    Failed(String),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(why) => write!(f, "the source failed: {why}"),
        }
    }
}

impl std::error::Error for StreamError {}

/// What the journal tells a collector after a commit (ADR 0020): the data of the stream up to
/// this point is committed. The collector may keep state about it, and nothing more.
///
/// The journal sends one after every commit of a run, and one at the end of a run that had
/// nothing to commit. A run that stops with an error sends none after the error: what the
/// collector last heard is what the journal holds. A collector never moves its own position
/// ahead of an acknowledgement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acknowledgement {
    /// The sequence number of the journal entry that holds this state: the head of the journal
    /// chain after the commit. It is 0 when the journal chain of the source is empty.
    pub sequence: u64,
    /// The connector cursor that the journal holds now (format.md 5.5.5.1). A commit in the
    /// middle of a run holds the cursor of the commit before it, and the last commit holds the
    /// new cursor. `None` when the source has no cursor.
    pub cursor: Option<Vec<u8>>,
    /// Whether this ends the run: every item of the run is committed, and `cursor` is the cursor
    /// that the collector gave.
    pub last: bool,
}

/// The collector end of an item stream: what the journal pulls from.
#[allow(async_fn_in_trait)]
pub trait ItemStream {
    /// Reports what the source has, or what changed since `cursor`.
    ///
    /// `cursor` is the cursor of the last committed run, or `None` for the first
    /// run. A collector that cannot use a cursor ignores it and reports a complete
    /// list.
    async fn changes(&mut self, cursor: Option<&[u8]>) -> Result<Changes, StreamError>;

    /// Hears that the journal has committed (see [`Acknowledgement`]). A collector that keeps no
    /// state has nothing to do, and this is the default.
    async fn acknowledge(&mut self, acknowledgement: &Acknowledgement) -> Result<(), StreamError> {
        let _ = acknowledgement;
        Ok(())
    }
}
