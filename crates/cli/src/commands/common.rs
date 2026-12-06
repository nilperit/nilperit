//! What more than one command needs.

use crate::error::CliError;
use crate::exec::block_on;
use crate::progress::{Reporter, Status};
use nilperit_format::SourceId;
use nilperit_reader::{PackIndex, Snapshots, Store, StoreError};
use nilperit_target_fs::FsTarget;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// The time of this machine in milliseconds since 1970.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// A journal that is open for reading: the index of its packs and its snapshot headers.
pub struct OpenJournal {
    pub store: Store<FsTarget>,
    pub index: PackIndex,
    pub snapshots: Snapshots,
}

/// Opens the journal (it needs no key) and reads the index of the packs and the snapshot
/// headers. A pack or a header that cannot be used does not stop this: the caller finds them
/// in `index.skipped()` and `snapshots.skipped()` (damage stays local). A large journal takes
/// time here, so the reporter tells the steps.
pub fn open_journal_folder(
    folder: &Path,
    reporter: &Reporter<'_, '_>,
) -> Result<OpenJournal, CliError> {
    reporter.report(Status::step("Opening the journal"));
    let vault = block_on(Store::open_journal(FsTarget::new(folder))).map_err(CliError::Store)?;
    reporter.report(Status::step("Reading the packs"));
    let index = block_on(vault.scan_packs()).map_err(|e| CliError::Store(StoreError::Target(e)))?;
    reporter.report(Status::step("Reading the snapshots"));
    let snapshots =
        block_on(vault.read_snapshots()).map_err(|e| CliError::Store(StoreError::Target(e)))?;
    Ok(OpenJournal {
        store: vault,
        index,
        snapshots,
    })
}

/// A source ID as the list of sources shows it: 32 hexadecimal characters.
pub fn parse_source_id(text: &str) -> Result<SourceId, CliError> {
    if text.len() != 32 || !text.is_ascii() {
        return Err(CliError::BadSourceId);
    }
    let mut bytes = [0u8; 16];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| CliError::BadSourceId)?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| CliError::BadSourceId)?;
    }
    Ok(SourceId::from_bytes(bytes))
}
